#!/usr/bin/env python3
"""Compare libmarrow_plutus with the official uplc on each builtin, with arguments at the
edges of its domain: the result, success or failure, and the units used.

usage: python3 tests/plutus_builtins.py UPLC_DIR [--library DIR] [--jobs N] [--only REGEX]

Run from the repository root after `bash scripts/plutus.sh build`. UPLC_DIR holds
uplc-1.36.0.0/uplc, uplc-1.45.0.0/uplc and uplc-1.71.0.0/uplc, as fixtures/plutus/releases.py
uses them (cardano-node 10.1.4, 10.4.1 and 10.5.3, and 11.2.4).

A case is a closed term. It runs once under each release, ledger language and protocol version
that admits its builtins, with the cost model of the uplc that evaluates it. uplc evaluates the
term; a result is then compared with that constant inside a script, which uplc and the library
must both accept with the same units. A term that fails or runs out of budget must do the same
in the library, with the same units.
"""

import argparse
import concurrent.futures
import ctypes
import functools
import hashlib
import json
import os
import random
import re
import subprocess
import sys
import tempfile
from collections import Counter, defaultdict
from pathlib import Path

sys.set_int_max_str_digits(0)  # integers of several kilobytes
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "fixtures/plutus"))
from releases import Bits  # noqa: E402  the FLAT bit writer of the decoder fixtures

# The budget of every case: large enough that only the sizes past any transaction exhaust it.
CPU, MEMORY = 10**14, 10**12

# Release, language, protocol major, uplc version and its builtin semantics variant.
CONFIGS = [
    (136, 1, 8, "1.36.0.0", "A"),
    (136, 2, 8, "1.36.0.0", "A"),
    (136, 2, 10, "1.36.0.0", "B"),
    (136, 3, 10, "1.36.0.0", "C"),
    (145, 1, 10, "1.45.0.0", "B"),
    (145, 2, 10, "1.45.0.0", "B"),
    (145, 3, 10, "1.45.0.0", "C"),
    (171, 2, 10, "1.71.0.0", "B"),
    (171, 3, 10, "1.71.0.0", "C"),
    (171, 1, 11, "1.71.0.0", "D"),
    (171, 2, 11, "1.71.0.0", "D"),
    (171, 3, 11, "1.71.0.0", "E"),
]

# The builtins by their FLAT tag, as availability.json orders them.
NAMES = """addInteger subtractInteger multiplyInteger divideInteger quotientInteger
remainderInteger modInteger equalsInteger lessThanInteger lessThanEqualsInteger appendByteString
consByteString sliceByteString lengthOfByteString indexByteString equalsByteString
lessThanByteString lessThanEqualsByteString sha2_256 sha3_256 blake2b_256 verifyEd25519Signature
appendString equalsString encodeUtf8 decodeUtf8 ifThenElse chooseUnit trace fstPair sndPair
chooseList mkCons headList tailList nullList chooseData constrData mapData listData iData bData
unConstrData unMapData unListData unIData unBData equalsData mkPairData mkNilData mkNilPairData
serialiseData verifyEcdsaSecp256k1Signature verifySchnorrSecp256k1Signature bls12_381_G1_add
bls12_381_G1_neg bls12_381_G1_scalarMul bls12_381_G1_equal bls12_381_G1_compress
bls12_381_G1_uncompress bls12_381_G1_hashToGroup bls12_381_G2_add bls12_381_G2_neg
bls12_381_G2_scalarMul bls12_381_G2_equal bls12_381_G2_compress bls12_381_G2_uncompress
bls12_381_G2_hashToGroup bls12_381_millerLoop bls12_381_mulMlResult bls12_381_finalVerify
keccak_256 blake2b_224 integerToByteString byteStringToInteger andByteString orByteString
xorByteString complementByteString readBit writeBits replicateByte shiftByteString
rotateByteString countSetBits findFirstSetBit ripemd_160 expModInteger dropList lengthOfArray
listToArray indexArray bls12_381_G1_multiScalarMul bls12_381_G2_multiScalarMul insertCoin
lookupCoin unionValue valueContains valueData unValueData scaleValue""".split()
FORCES = {"ifThenElse": 1, "chooseUnit": 1, "trace": 1, "fstPair": 2, "sndPair": 2, "chooseList": 2,
          "mkCons": 1, "headList": 1, "tailList": 1, "nullList": 1, "chooseData": 1, "dropList": 1,
          "lengthOfArray": 1, "listToArray": 1, "indexArray": 1}


# Terms.

def builtin(name):
    term = f"(builtin {name})"
    for _ in range(FORCES.get(name, 0)):
        term = f"(force {term})"
    return term


def app(name, *arguments):
    return f"[{builtin(name)} {' '.join(arguments)}]"


def num(value):
    return f"(con integer {value})"


def bs(value):
    return f"(con bytestring #{value.hex()})"


def text(value):
    escaped = "".join("\\\\" if c == "\\" else '\\"' if c == '"' else f"\\x{ord(c):x}\\&"
                      if ord(c) < 0x20 or ord(c) == 0x7F else c for c in value)
    return f'(con string "{escaped}")'


def boolean(value):
    return f"(con bool {value})"


UNIT = "(con unit ())"


def data(item):
    return f"(con data ({item}))"


def i_data(value):
    return f"I {value}"


def b_data(value):
    return f"B #{value.hex()}"


def list_data(*items):
    return f"List [{', '.join(items)}]"


def map_data(*pairs):
    return f"Map [{', '.join(f'({k}, {v})' for k, v in pairs)}]"


def constr_data(tag, *items):
    return f"Constr {tag} [{', '.join(items)}]"


def con_list(kind, items):
    return f"(con (list {kind}) [{', '.join(items)}])"


def pattern(length, seed=7):
    return bytes((i * seed + i // 5 + 1) & 0xFF for i in range(length))


# The expected constant that uplc printed.

def split_top(body):
    """The items of a bracketed list, at the commas outside brackets and strings."""
    items, depth, start, i, quoted = [], 0, 0, 0, False
    while i < len(body):
        c = body[i]
        if quoted:
            if c == "\\":
                i += 1
            elif c == '"':
                quoted = False
        elif c == '"':
            quoted = True
        elif c in "([":
            depth += 1
        elif c in ")]":
            depth -= 1
        elif c == "," and depth == 0:
            items.append(body[start:i].strip())
            start = i + 1
        i += 1
    last = body[start:].strip()
    return items + [last] if last else items


def parse_type(source, at):
    while source[at].isspace():
        at += 1
    if source[at] != "(":
        end = at
        while not (source[end].isspace() or source[end] in "()"):
            end += 1
        return source[at:end], end
    kind, at = parse_type(source, at + 1)
    arguments = []
    while True:
        while source[at].isspace():
            at += 1
        if source[at] == ")":
            return (kind, *arguments), at + 1
        argument, at = parse_type(source, at)
        arguments.append(argument)


def parse_constant(source):
    """(type, value text) of `(con TYPE VALUE)`."""
    source = re.sub(r"\n\s*", " ", source)  # uplc breaks long values into lines
    assert source.startswith("(con") and source.endswith(")"), source
    kind, at = parse_type(source, 4)
    return kind, source[at:-1].strip()


def both(a, b):
    return app("ifThenElse", a, b, boolean(False))


def data_text(value):
    return value[1:-1] if value.startswith("(") else value


def data_tree(value):
    """(constructor, fields...) of a Data item that uplc printed."""
    kind, _, rest = data_text(value).partition(" ")
    if kind == "I":
        return ("I", int(rest))
    if kind == "B":
        return ("B", rest)
    if kind == "Constr":
        tag, _, rest = rest.partition(" ")
        return ("Constr", int(tag), [data_tree(item) for item in split_top(rest[1:-1])])
    if kind == "List":
        return ("List", [data_tree(item) for item in split_top(rest[1:-1])])
    assert kind == "Map", value
    pairs = [split_top(pair[1:-1]) for pair in split_top(rest[1:-1])]
    return ("Map", [(data_tree(k), data_tree(v)) for k, v in pairs])


def writable(tree):
    """FLAT holds Data as CBOR, whose decoder reads only constructor tags of 64 bits."""
    kind = tree[0]
    if kind == "Constr":
        return 0 <= tree[1] < 2**64 and all(map(writable, tree[2]))
    if kind == "List":
        return all(map(writable, tree[1]))
    return kind != "Map" or all(writable(k) and writable(v) for k, v in tree[1])


def data_term(value):
    """A term for the Data item that uplc printed, also where no FLAT constant can hold it."""
    tree = data_tree(value)
    if writable(tree):
        return data(data_text(value))

    def build(tree):
        kind = tree[0]
        if kind == "I":
            return data(f"I {tree[1]}")
        if kind == "B":
            return data(f"B {tree[1]}")
        if kind == "Map":
            pairs = app("mkNilPairData", UNIT)
            for k, v in reversed(tree[1]):
                pairs = app("mkCons", app("mkPairData", build(k), build(v)), pairs)
            return app("mapData", pairs)
        items = app("mkNilData", UNIT)
        for item in reversed(tree[-1]):
            items = app("mkCons", build(item), items)
        return app("listData", items) if kind == "List" else app("constrData", num(tree[1]), items)

    return build(tree)


def equal(term, kind, value):
    """A term that is True iff term is the constant of this type and value text."""
    if kind == "integer":
        return app("equalsInteger", term, num(value))
    if kind == "bytestring":
        return app("equalsByteString", term, f"(con bytestring {value})")
    if kind == "string":
        return app("equalsString", term, f"(con string {value})")
    if kind == "bool":
        return term if value == "True" else app("ifThenElse", term, boolean(False), boolean(True))
    if kind == "unit":
        return app("chooseUnit", term, boolean(True))
    if kind == "data":
        return app("equalsData", term, data_term(value))
    if kind == "bls12_381_G1_element":
        return app("equalsByteString", app("bls12_381_G1_compress", term), f"(con bytestring #{value[2:]})")
    if kind == "bls12_381_G2_element":
        return app("equalsByteString", app("bls12_381_G2_compress", term), f"(con bytestring #{value[2:]})")
    if kind == "value":
        entries = []
        for currency in split_top(value[1:-1]):
            name, tokens = split_top(currency[1:-1])
            pairs = [split_top(token[1:-1]) for token in split_top(tokens[1:-1])]
            entries.append((f"B {name}", map_data(*((f"B {t}", f"I {q}") for t, q in pairs))))
        return app("equalsData", app("valueData", term), data(map_data(*entries)))
    head, *arguments = kind
    if head == "pair":
        first, second = split_top(value[1:-1])
        return both(equal(app("fstPair", term), arguments[0], first),
                    equal(app("sndPair", term), arguments[1], second))
    items = split_top(value[1:-1])
    if head == "list":
        tail, checks = term, []
        for item in items:
            checks.append(equal(app("headList", tail), arguments[0], item))
            tail = app("tailList", tail)
        checks.append(app("nullList", tail))
    else:
        assert head == "array", kind
        checks = [app("equalsInteger", app("lengthOfArray", term), num(len(items)))]
        checks += [equal(app("indexArray", term, num(i)), arguments[0], item) for i, item in enumerate(items)]
    return functools.reduce(both, checks)


def expect(term, result):
    """The script that returns unit iff term evaluates to the constant that uplc printed."""
    kind, value = parse_constant(result)
    check = equal("r", kind, value)
    return (f"(force [{builtin('ifThenElse')} [(lam r {check}) {term}] "
            f"(delay {UNIT}) (delay (error))])")


# Cases.

P64, P63 = 2**64, 2**63
INTEGER_PAIRS = [
    (0, 0), (1, 0), (-1, 0), (0, 1), (0, -1), (1, 1), (7, 2), (-7, 2), (7, -2), (-7, -2), (2, 7),
    (-2, 7), (2, -7), (-2, -7), (6, 3), (-6, 3), (6, -3), (-6, -3), (1, -1), (-1, -1),
    (P63 - 1, 1), (P63 - 1, -1), (-P63, -1), (-P63, 1), (-P63, -P63), (P63, -1), (P63, P63 - 1),
    (-P63 - 1, 2), (P63 - 1, P63 - 1), (P64 - 1, 1), (P64, P64), (P64, -3), (-P64, 3), (P64 + 1, P64),
    (2**127, -(2**127)), (2**128 - 1, P64 + 1), (10**40, 10**20), (-(10**40), 10**20), (10**40, -7),
    (2**255, 3), (3, 2**255), (-3, 2**255), (3, -(2**255)), (2**1000 + 12345, 2**500 - 1),
    (-(2**1000), 2**500 + 3), (2**4096 - 1, P64), (P64, 2**4096 - 1), (0, 2**4096), (2**4096, 0),
    (12345678901234567890123456789, -987654321),
]
BYTES = [b"", b"\x00", b"\x01", b"\xff", b"\x00\x00", b"abc", pattern(7), pattern(8), pattern(9),
         pattern(63), pattern(64), pattern(65), pattern(127), pattern(129), pattern(1000)]
INT_EDGES = [-P64, -P63 - 1, -P63, -1, 0, 1, 2, P63 - 1, P63, P64, 2**128]


def integer_cases():
    for name in NAMES[:10]:
        for x, y in INTEGER_PAIRS:
            yield name, app(name, num(x), num(y))
    huge = 2**65535 - 12345
    for x, y in [(huge, 3), (-huge, huge), (huge, -(2**32768)), (3, huge), (huge, 0)]:
        for name in ["addInteger", "multiplyInteger", "divideInteger", "modInteger", "quotientInteger",
                     "remainderInteger", "equalsInteger", "lessThanInteger"]:
            yield name, app(name, num(x), num(y))


def bytestring_cases():
    for a in [b"", b"\x00", b"abc", pattern(8), pattern(65)]:
        for b in [b"", b"\xff", pattern(9), pattern(200)]:
            yield "appendByteString", app("appendByteString", bs(a), bs(b))
    for n in [0, 1, 127, 128, 255, 256, 257, -1, -255, -256, -257, P63, -P63, P64, P64 + 5, -P64 - 5, 2**128 + 7]:
        for b in [b"", b"\x01\x02"]:
            yield "consByteString", app("consByteString", num(n), bs(b))
    source = pattern(10)
    for skip in [-P64, -P63 - 1, -P63, -1, 0, 1, 9, 10, 11, P63 - 1, P63, P64]:
        for take in [-P63 - 1, -1, 0, 1, 10, 11, P63 - 1, P63, P64]:
            yield "sliceByteString", app("sliceByteString", num(skip), num(take), bs(source))
    for take in [0, 1, 100]:
        yield "sliceByteString", app("sliceByteString", num(3), num(take), bs(b""))
        yield "sliceByteString", app("sliceByteString", num(64), num(take), bs(pattern(128)))
    for b in BYTES:
        yield "lengthOfByteString", app("lengthOfByteString", bs(b))
    for b in [b"", b"\x07", pattern(10)]:
        for index in [-P64, -P63 - 1, -P63, -1, 0, 1, 9, 10, P63 - 1, P63, P64, 2**128]:
            yield "indexByteString", app("indexByteString", bs(b), num(index))
    pairs = [(b"", b""), (b"", b"\x00"), (b"\x00", b""), (b"a", b"a"), (b"a", b"b"), (b"b", b"a"),
             (b"a", b"ab"), (b"ab", b"a"), (b"\x7f", b"\x80"), (b"\x80", b"\x7f"), (pattern(100), pattern(100)),
             (pattern(100), pattern(100) + b"\x00"), (pattern(99) + b"\x00", pattern(99) + b"\x01")]
    for name in ["equalsByteString", "lessThanByteString", "lessThanEqualsByteString"]:
        for a, b in pairs:
            yield name, app(name, bs(a), bs(b))


HASHES = ["sha2_256", "sha3_256", "blake2b_256", "keccak_256", "blake2b_224", "ripemd_160"]


def hash_cases():
    for name in HASHES:
        for length in [0, 1, 3, 31, 32, 33, 55, 56, 63, 64, 65, 71, 72, 111, 112, 127, 128, 129,
                       135, 136, 137, 199, 200, 201, 1000]:
            yield name, app(name, bs(pattern(length, 11)))


class Ed25519:
    """RFC 8032 arithmetic, enough to sign and to make points of every order."""

    p = 2**255 - 19
    order = 2**252 + 27742317777372353535851937790883648493
    d = -121665 * pow(121666, p - 2, p) % p

    @classmethod
    def add(cls, a, b):
        p = cls.p
        x1, y1, z1, t1 = a
        x2, y2, z2, t2 = b
        e_a, e_b = (y1 - x1) * (y2 - x2) % p, (y1 + x1) * (y2 + x2) % p
        e_c, e_d = 2 * t1 * t2 * cls.d % p, 2 * z1 * z2 % p
        e, f, g, h = e_b - e_a, e_d - e_c, e_d + e_c, e_b + e_a
        return e * f % p, g * h % p, f * g % p, e * h % p

    @classmethod
    def mul(cls, scalar, point):
        result = (0, 1, 1, 0)
        while scalar:
            if scalar & 1:
                result = cls.add(result, point)
            point = cls.add(point, point)
            scalar >>= 1
        return result

    @classmethod
    def affine(cls, point):
        inverse = pow(point[2], cls.p - 2, cls.p)
        return point[0] * inverse % cls.p, point[1] * inverse % cls.p

    @classmethod
    def encode(cls, point):
        x, y = cls.affine(point)
        return (y | (x & 1) << 255).to_bytes(32, "little")

    @classmethod
    def from_y(cls, y, sign):
        p = cls.p
        x2 = (y * y - 1) * pow(cls.d * y * y + 1, p - 2, p) % p
        x = pow(x2, (p + 3) // 8, p)
        if (x * x - x2) % p:
            x = x * pow(2, (p - 1) // 4, p) % p
        if (x * x - x2) % p or x == 0 and sign:
            return None
        x = p - x if x & 1 != sign else x
        return x, y, 1, x * y % p

    @classmethod
    def base(cls):
        return cls.from_y(4 * pow(5, cls.p - 2, cls.p) % cls.p, 0)

    @classmethod
    def torsion(cls):
        """The eight points of small order."""
        identity = cls.encode((0, 1, 1, 0))
        for y in range(2, 100):
            point = cls.from_y(y, 0)
            if point:
                generator = cls.mul(cls.order, point)
                if cls.encode(cls.mul(4, generator)) != identity:
                    return [cls.mul(k, generator) for k in range(8)]
        raise AssertionError("no point of order 8")


def challenge(r, key, message):
    return int.from_bytes(hashlib.sha512(r + key + message).digest(), "little") % Ed25519.order


def ed25519_inputs():
    """(public key, message, signature): valid ones, and each rule of a strict verifier broken."""
    curve, order, p = Ed25519, Ed25519.order, Ed25519.p
    base = curve.base()
    multiplier = 0x1234567890ABCDEF1234567890ABCDEF % order
    key_point = curve.mul(multiplier, base)
    key = curve.encode(key_point)
    nonce = 0xFEDCBA0987654321FEDCBA0987654321 % order
    r_point = curve.mul(nonce, base)
    r = curve.encode(r_point)

    def signature(message, r=r, key=key, multiplier=multiplier, nonce=nonce):
        s = (nonce + challenge(r, key, message) * multiplier) % order
        return r + s.to_bytes(32, "little")

    for message in [b"", b"a", pattern(32), pattern(64), pattern(65), pattern(500)]:
        yield key, message, signature(message)
    message = b"marrow"
    good = signature(message)
    s = int.from_bytes(good[32:], "little")
    yield key, message + b"!", good
    for other in [s + order, s + 2 * order, s + 7 * order, s | 1 << 255, s | 0xE0 << 248, order, 0]:
        yield key, message, r + (other % 2**256).to_bytes(32, "little")
    yield key, message, good[:63]
    yield key, message, good + b"\x00"
    yield key, message, b""
    yield key[:31], message, good
    yield key + b"\x00", message, good
    yield b"", message, good
    torsion = curve.torsion()
    encodings = [curve.encode(point) for point in torsion]
    # Non-canonical encodings of small order: y + p, and x = 0 with the sign bit.
    for encoding in list(encodings):
        y = int.from_bytes(encoding, "little") & (1 << 255) - 1
        sign = encoding[31] >> 7
        if y < 19:
            encodings.append((y + p | sign << 255).to_bytes(32, "little"))
        if curve.from_y(y, 1) is None and not sign:
            encodings.append((y | 1 << 255).to_bytes(32, "little"))
    for weak in encodings:
        # A key of small order: s = r verifies without cofactor if h is a multiple of 8.
        for i in range(200):
            message = b"weak key %d" % i
            if challenge(r, weak, message) % 8 == 0:
                break
        yield weak, message, r + nonce.to_bytes(32, "little")
        yield weak, b"weak key", r + nonce.to_bytes(32, "little")
        # R of small order, s = h * multiplier.
        message = b"weak R"
        yield key, message, weak + (challenge(weak, key, message) * multiplier % order).to_bytes(32, "little")
    # A key and an R with a component of order 8: verified with or without the cofactor.
    for k in [1, 2, 4]:
        mixed = curve.encode(curve.add(key_point, torsion[k]))
        seen = set()
        for i in range(400):
            message = b"mixed key %d" % i
            divisible = challenge(r, mixed, message) % 8 == 0
            if divisible not in seen:
                seen.add(divisible)
                yield mixed, message, signature(message, key=mixed)
        mixed_r = curve.encode(curve.add(r_point, torsion[k]))
        yield key, b"mixed R", signature(b"mixed R", r=mixed_r)
    # Keys and R that are no curve points, or whose y is not below p.
    off_curve = next(y for y in range(2, 100) if curve.from_y(y, 0) is None)
    on_curve = [y for y in range(2, 19) if curve.from_y(y, 0)]
    for bad in [off_curve.to_bytes(32, "little")] + [(y + p).to_bytes(32, "little") for y in on_curve[:3]]:
        yield bad, message, good
        yield key, message, bad + good[32:]


class Secp256k1:
    p = 2**256 - 2**32 - 977
    n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
    g = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
         0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)

    @classmethod
    def add(cls, a, b):
        p = cls.p
        if a is None or b is None:
            return a or b
        if a[0] == b[0] and (a[1] + b[1]) % p == 0:
            return None
        slope = (3 * a[0] * a[0] * pow(2 * a[1], p - 2, p) if a == b
                 else (b[1] - a[1]) * pow(b[0] - a[0], p - 2, p)) % p
        x = (slope * slope - a[0] - b[0]) % p
        return x, (slope * (a[0] - x) - a[1]) % p

    @classmethod
    def mul(cls, k, point):
        result = None
        while k:
            if k & 1:
                result = cls.add(result, point)
            point = cls.add(point, point)
            k >>= 1
        return result

    @classmethod
    def lift(cls, x):
        """The point with this x and an even y, or None."""
        y2 = (x * x * x + 7) % cls.p
        y = pow(y2, (cls.p + 1) // 4, cls.p)
        if y * y % cls.p != y2:
            return None
        return x, y if y % 2 == 0 else cls.p - y

    @classmethod
    def compress(cls, point):
        return bytes([2 + point[1] % 2]) + point[0].to_bytes(32, "big")


def word(value):
    return value.to_bytes(32, "big")


def ecdsa_inputs():
    curve, n, p = Secp256k1, Secp256k1.n, Secp256k1.p
    multiplier = 0xC0FFEE1234567890C0FFEE1234567890C0FFEE
    point = curve.mul(multiplier, curve.g)
    key = curve.compress(point)
    message = hashlib.sha256(b"marrow ecdsa").digest()
    z = int.from_bytes(message, "big")
    k = 0x1BADB0021BADB0021BADB0021BADB002
    r = curve.mul(k, curve.g)[0] % n
    s = pow(k, n - 2, n) * (z + r * multiplier) % n
    low, high = min(s, n - s), max(s, n - s)

    def recovered(x_point, r_value, s_value):
        """A key that makes (r, s) a signature of the message, whatever s is."""
        inverse = pow(r_value, n - 2, n)
        q = curve.add(curve.mul(s_value * inverse % n, x_point), curve.mul(-z * inverse % n, curve.g))
        return curve.compress(q)

    good = word(r) + word(low)
    yield key, message, good
    yield key, message, word(r) + word(high)
    yield curve.compress((point[0], p - point[1])), message, good
    for r_value, s_value in [(0, low), (r, 0), (0, 0), (n, low), (r, n), (n + 1, low), (r, n + 1),
                             (2**256 - 1, low), (r, 2**256 - 1), (n - 1, low), (r, n - 1), (1, 1)]:
        yield key, message, word(r_value) + word(s_value)
    nonce_point = curve.mul(k, curve.g)
    for s_value in [1, 2, n // 2, n // 2 + 1, n - 1]:
        yield recovered(nonce_point, r, s_value), message, word(r) + word(s_value)
    # x(R) in [n, p): then r = x(R) - n.
    x = next(x for x in range(n + 1, p) if curve.lift(x))
    yield recovered(curve.lift(x), x - n, 3), message, word(x - n) + word(3)
    yield recovered(curve.lift(x), x - n, 3), message, word(x) + word(3)
    for bad_message in [b"", message[:31], message + b"\x00", pattern(64)]:
        yield key, bad_message, good
    for bad_key in [b"", key[:32], key + b"\x00", b"\x04" + key[1:], b"\x00" + key[1:], b"\x05" + key[1:],
                    b"\x06" + key[1:], b"\x07" + key[1:], b"\x02" + word(p), b"\x02" + word(p + 1),
                    b"\x02" + word(2**256 - 1), b"\x02" + word(0),
                    b"\x02" + word(next(x for x in range(1, 100) if not curve.lift(x))),
                    b"\x04" + word(point[0]) + word(point[1])]:
        yield bad_key, message, good
    for bad_signature in [b"", good[:63], good + b"\x00"]:
        yield key, message, bad_signature
    # Errors of two arguments at once.
    yield b"\x02" + word(p), message, b""
    yield key, b"", word(n) + word(low)


def tagged_hash(tag, content):
    prefix = hashlib.sha256(tag).digest()
    return hashlib.sha256(prefix + prefix + content).digest()


def schnorr_inputs():
    curve, n, p = Secp256k1, Secp256k1.n, Secp256k1.p
    multiplier = 0xB00B5B00B5B00B5B00B5B00B5B00B5B00B5
    point = curve.mul(multiplier, curve.g)
    multiplier = n - multiplier if point[1] % 2 else multiplier
    key = word(point[0])

    def signature(message, odd=False, k=0x2BADF00D2BADF00D2BADF00D):
        r = curve.mul(k, curve.g)
        if (r[1] % 2 == 1) != odd:
            k = n - k
        e = int.from_bytes(tagged_hash(b"BIP0340/challenge", word(r[0]) + key + message), "big") % n
        return word(r[0]) + word((k + e * multiplier) % n)

    for message in [b"", b"a", pattern(31), pattern(32), pattern(33), pattern(100), pattern(1000)]:
        yield key, message, signature(message)
    message = hashlib.sha256(b"marrow schnorr").digest()
    good = signature(message)
    r, s = good[:32], int.from_bytes(good[32:], "big")
    yield key, message, signature(message, odd=True)
    yield key, message + b"\x00", good
    for other_r in [p, p + 1, 2**256 - 1, 0, n]:
        yield key, message, word(other_r) + word(s)
    for other_s in [n, n + 1, (s + n) % 2**256, 2**256 - 1, 0]:
        yield key, message, r + word(other_s)
    # R at infinity: s = e * multiplier.
    e = int.from_bytes(tagged_hash(b"BIP0340/challenge", r + key + message), "big") % n
    yield key, message, r + word(e * multiplier % n)
    off_curve = next(x for x in range(1, 100) if not curve.lift(x))
    small = next(x for x in range(1, 100) if curve.lift(x))
    for bad_key in [b"", key[:31], key + b"\x00", word(p), word(p + small), word(2**256 - 1),
                    word(off_curve), word(0), b"\x02" + key]:
        yield bad_key, message, good
    for bad_signature in [b"", good[:63], good + b"\x00"]:
        yield key, message, bad_signature
    yield word(off_curve), message, b""


def signature_cases():
    for name, inputs in [("verifyEd25519Signature", ed25519_inputs()),
                         ("verifyEcdsaSecp256k1Signature", ecdsa_inputs()),
                         ("verifySchnorrSecp256k1Signature", schnorr_inputs())]:
        for key, message, signature in inputs:
            yield name, app(name, bs(key), bs(message), bs(signature))


STRINGS = ["", "a", "abc", "abcd", "abcde", "é", "€", "𝄞", "éa€𝄞", "\x00", "a\x00b",
           "abcdefgh" * 4, "é" * 9, "\U0010FFFF", "\ud7ff\ue000", "\ufeff", "\\\"\n\t\x7f"]
UTF8 = [b"", b"a", b"\xc3\xa9", b"\xe2\x82\xac", b"\xf0\x9d\x84\x9e", b"\xef\xbb\xbf", b"\xef\xbf\xbe",
        b"\xed\x9f\xbf", b"\xee\x80\x80", b"\xf4\x8f\xbf\xbf", b"\x80", b"\xbf", b"\xc0\xaf", b"\xc1\xbf",
        b"\xc2", b"\xc3", b"\xe0\x80\xaf", b"\xed\xa0\x80", b"\xed\xbf\xbf", b"\xf0\x80\x80\xaf",
        b"\xf4\x90\x80\x80", b"\xf5\x80\x80\x80", b"\xfe", b"\xff", b"\xe2\x82", b"ab\xc3", b"\xc3a",
        b"a" * 63 + b"\xff", b"\xc3\xa9" * 40]


def string_cases():
    for a in STRINGS:
        yield "appendString", app("appendString", text(a), text("x€"))
        yield "appendString", app("appendString", text("ab"), text(a))
        yield "equalsString", app("equalsString", text(a), text(a))
        yield "equalsString", app("equalsString", text(a), text(a + "x"))
        yield "encodeUtf8", app("encodeUtf8", text(a))
    for a, b in [("abc", "abd"), ("é", "e\u0301"), ("", "a")]:
        yield "equalsString", app("equalsString", text(a), text(b))
    for value in UTF8:
        yield "decodeUtf8", app("decodeUtf8", bs(value))


def lists():
    """A list of each element type in each representation the machine has."""
    items = [num(1), num(2), num(3)]
    built = app("mkCons", num(1), app("mkCons", num(2), app("mkCons", num(3), con_list("integer", []))))
    datas = [i_data(1), b_data(b"\x02"), list_data()]
    built_data = app("mkCons", data(datas[0]), app("mkCons", data(datas[1]),
                     app("mkCons", data(datas[2]), app("mkNilData", UNIT))))
    pairs = [f"({i_data(1)}, {b_data(b'')})", f"({list_data()}, {i_data(-1)})"]
    built_pairs = app("mkCons", app("mkPairData", data(i_data(1)), data(b_data(b""))),
                      app("mkCons", app("mkPairData", data(list_data()), data(i_data(-1))),
                          app("mkNilPairData", UNIT)))
    from_map = app("unMapData", data(map_data((i_data(1), b_data(b"")), (list_data(), i_data(-1)))))
    from_constr = app("sndPair", app("unConstrData", data(constr_data(5, *datas))))
    return {
        "constant": con_list("integer", [n[len("(con integer "):-1] for n in items]),
        "consed": built,
        "empty": con_list("integer", []),
        "data constant": con_list("data", datas),
        "data consed": built_data,
        "data of list": app("unListData", data(list_data(*datas))),
        "data of constr": from_constr,
        "data tail": app("tailList", app("unListData", data(list_data(*datas)))),
        "pairs constant": con_list("(pair data data)", pairs),
        "pairs consed": built_pairs,
        "pairs of map": from_map,
        "pairs tail": app("tailList", from_map),
        "data empty": app("mkNilData", UNIT),
        "pairs empty": app("mkNilPairData", UNIT),
        "bools": con_list("bool", ["True", "False"]),
        "lists": con_list("(list integer)", ["[1]", "[]"]),
    }


def list_cases():
    for label, value in lists().items():
        for name in ["headList", "tailList", "nullList"]:
            yield name, app(name, value)
        yield "chooseList", app("chooseList", value, num(1), num(2))
        for n in [-P64, -P63 - 1, -P63, -1, 0, 1, 2, 3, 4, 2**31, P63 - 1, P63, P64]:
            if label in ("constant", "data consed", "pairs of map", "empty") or n in (-1, 1, 3):
                yield "dropList", app("dropList", num(n), value)
        if label.startswith("data"):
            yield "listData", app("listData", value)
            yield "constrData", app("constrData", num(7), value)
            yield "mkCons", app("mkCons", data(i_data(9)), value)
            yield "mkCons", app("mkCons", num(9), value)
        elif label.startswith("pairs"):
            yield "mapData", app("mapData", value)
            yield "mkCons", app("mkCons", app("mkPairData", data(i_data(9)), data(i_data(8))), value)
            yield "mkCons", app("mkCons", "(con (pair data data) (I 9, I 8))", value)
            yield "mkCons", app("mkCons", "(con (pair integer integer) (9, 8))", value)
            yield "mkCons", app("mkCons", data(i_data(9)), value)
        elif label in ("constant", "consed", "empty"):
            yield "mkCons", app("mkCons", num(9), value)
            yield "mkCons", app("mkCons", bs(b"a"), value)
            yield "mkCons", app("mkCons", data(i_data(9)), value)
            yield "listData", app("listData", value)
            yield "mapData", app("mapData", value)
    yield "mkCons", app("mkCons", num(1), num(2))
    for name in ["headList", "tailList", "nullList"]:
        yield name, app(name, num(1))
    for pair in ["(con (pair integer bytestring) (1, #02))", app("mkPairData", data(i_data(1)), data(list_data())),
                 app("headList", lists()["pairs of map"]), app("headList", lists()["pairs constant"]),
                 app("unConstrData", data(constr_data(P64 - 1, i_data(1))))]:
        yield "fstPair", app("fstPair", pair)
        yield "sndPair", app("sndPair", pair)
    for name in ["fstPair", "sndPair"]:
        yield name, app(name, con_list("integer", ["1", "2"]))
    for condition in [True, False]:
        yield "ifThenElse", app("ifThenElse", boolean(condition), num(1), bs(b"two"))
    yield "ifThenElse", app("ifThenElse", num(1), num(1), num(2))
    yield "chooseUnit", app("chooseUnit", UNIT, num(5))
    yield "chooseUnit", app("chooseUnit", boolean(True), num(5))
    for message in STRINGS:
        yield "trace", app("trace", text(message), num(5))
    yield "trace", app("trace", num(1), num(5))


def data_values():
    ints = [0, 1, 23, 24, 255, 256, 65535, 65536, 2**32 - 1, 2**32, P63 - 1, P63, P64 - 1, P64, -1,
            -24, -25, -256, -257, -P63, -P63 - 1, -P64, -P64 - 1, 2**512 - 1, 2**512, 2**520, -(2**520),
            2**1024 + 7, -(2**4096)]
    lengths = [0, 1, 23, 24, 31, 32, 63, 64, 65, 127, 128, 129, 192, 193, 255, 256, 1000]
    items = [i_data(v) for v in ints] + [b_data(pattern(length)) for length in lengths]
    for tag in [0, 1, 6, 7, 8, 101, 102, 126, 127, 128, 129, 1000, 2**32, P63, P64 - 1, P64, 2**128, -1, -P64 - 1]:
        items += [constr_data(tag), constr_data(tag, i_data(1), list_data())]
    items += [
        list_data(), list_data(i_data(1)), list_data(*[i_data(1)] * 30), list_data(list_data(list_data())),
        map_data(), map_data((i_data(1), i_data(2))), map_data((i_data(1), i_data(2)), (i_data(1), i_data(3))),
        map_data(*((i_data(k), b_data(b"")) for k in range(24))),
        constr_data(0, map_data((b_data(pattern(65)), list_data(constr_data(1, i_data(P64))))), list_data()),
    ]
    return items


def data_cases():
    values = data_values()
    for item in values:
        yield "serialiseData", app("serialiseData", data(item))
    for item in values[::7] + [list_data(), map_data((i_data(1), i_data(2)))]:
        yield "equalsData", app("equalsData", data(item), data(item))
    pairs = [(i_data(1), i_data(2)), (i_data(1), b_data(b"\x01")), (list_data(), map_data()),
             (list_data(i_data(1)), list_data(i_data(1), i_data(1))), (constr_data(0), constr_data(1)),
             (map_data((i_data(1), i_data(2)), (i_data(3), i_data(4))),
              map_data((i_data(3), i_data(4)), (i_data(1), i_data(2)))),
             (b_data(pattern(100)), b_data(pattern(101))), (i_data(2**200), i_data(2**200 + 1)),
             (constr_data(P64, list_data()), constr_data(P64, list_data())),
             (list_data(*[i_data(2**100)] * 50), i_data(1)), (i_data(1), list_data(*[i_data(2**100)] * 50))]
    for a, b in pairs:
        yield "equalsData", app("equalsData", data(a), data(b))
    variants = [constr_data(3, i_data(1)), map_data((i_data(1), i_data(2))), list_data(i_data(1)), i_data(5),
                b_data(b"ab"), constr_data(P64, i_data(1)), constr_data(-3), map_data(), list_data()]
    for item in variants:
        value = data(item)
        yield "chooseData", app("chooseData", value, num(1), num(2), num(3), num(4), num(5))
        for name in ["unConstrData", "unMapData", "unListData", "unIData", "unBData"]:
            yield name, app(name, value)
        yield "mkPairData", app("mkPairData", value, data(list_data()))
    for value in [0, 1, -1, P63, P64, 2**1000, -(2**1000)]:
        yield "iData", app("iData", num(value))
    for length in [0, 1, 64, 65, 1000]:
        yield "bData", app("bData", bs(pattern(length)))
    for tag in [0, 1, 6, 7, 127, 128, -1, -P64, P63 - 1, P63, P64 - 1, P64, 2**200]:
        for items in [app("mkNilData", UNIT), con_list("data", [i_data(1)])]:
            term = app("constrData", num(tag), items)
            yield "constrData", term
            yield "serialiseData", app("serialiseData", term)
            yield "equalsData", app("equalsData", term, term)
    yield "constrData", app("constrData", num(1), con_list("integer", ["1"]))
    yield "listData", app("listData", con_list("integer", []))
    yield "mapData", app("mapData", con_list("data", []))
    for name in ["mkNilData", "mkNilPairData"]:
        yield name, app(name, UNIT)
        yield name, app(name, num(0))
    yield "mkPairData", app("mkPairData", num(1), data(i_data(1)))
    yield "serialiseData", app("serialiseData", app("listData", app("unListData", data(list_data(i_data(1))))))


BLS_P = int("1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f624"
            "1eabfffeb153ffffb9feffffffffaaab", 16)
BLS_R = 0x73EDA753299D7D483339D80809A1D80553BDA402FFFE5BFEFFFFFFFF00000001
G1 = bytes.fromhex("97f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac58"
                   "6c55e83ff97a1aeffb3af00adb22c6bb")
G2 = bytes.fromhex("93e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e"
                   "024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb8")


def fp_sqrt(value):
    root = pow(value, (BLS_P + 1) // 4, BLS_P)
    return root if root * root % BLS_P == value % BLS_P else None


def g1_add(a, b):
    p = BLS_P
    if a is None or b is None:
        return a or b
    if a[0] == b[0] and (a[1] + b[1]) % p == 0:
        return None
    slope = (3 * a[0] * a[0] * pow(2 * a[1], p - 2, p) if a == b
             else (b[1] - a[1]) * pow(b[0] - a[0], p - 2, p)) % p
    x = (slope * slope - a[0] - b[0]) % p
    return x, (slope * (a[0] - x) - a[1]) % p


def encoded(x, flags, width=48):
    out = bytearray(x.to_bytes(width, "big"))
    out[0] |= flags
    return bytes(out)


def g2_square(a0, a1):
    """Whether a0 + a1 u is a square in Fp2 (its norm is one in Fp)."""
    return fp_sqrt((a0 * a0 + a1 * a1) % BLS_P) is not None


def g1_encodings():
    """Compressed G1 encodings: valid, each flag combination, and x at and above p."""
    p = BLS_P
    zero = bytes(48)
    yield G1
    yield bytes([G1[0] ^ 0x20]) + G1[1:]
    for flags in range(0, 256, 32):
        yield bytes([flags]) + zero[1:]  # x = 0 under each flag combination
        yield bytes([flags | G1[0] & 0x1F]) + G1[1:]
    yield b"\xc0" + zero[1:47] + b"\x01"
    yield b"\xc1" + zero[1:]
    yield b"\xc0\x01" + zero[2:]
    yield b"\xe0" + zero[1:47] + b"\x01"
    # x at and above p, and a point whose x + p still fits below 2^381.
    x, y = None, None
    gx = int.from_bytes(G1, "big") & (1 << 381) - 1
    gy = fp_sqrt(gx**3 + 4)
    gy = gy if (gy > (p - 1) // 2) == bool(G1[0] & 0x20) else p - gy
    point = (gx, gy)
    for _ in range(200):
        point = g1_add(point, (gx, gy))
        if point[0] + p < 1 << 381:
            x, y = point
            break
    sign = 0x20 if y > (p - 1) // 2 else 0
    yield encoded(x, 0x80 | sign)
    yield encoded(x + p, 0x80 | sign)
    yield encoded(p, 0x80)
    yield encoded(p - 1, 0x80)
    yield encoded(p + 1, 0x80)
    yield encoded((1 << 381) - 1, 0x80)
    yield encoded((1 << 381) - 1, 0xA0)
    # On the curve and outside the subgroup, and off the curve.
    off = [k for k in range(1, 60) if fp_sqrt(k**3 + 4) is None][:2]
    out = [k for k in range(1, 60) if fp_sqrt(k**3 + 4) is not None][:3]
    for k in out:
        yield encoded(k, 0x80)
        yield encoded(k, 0xA0)
        yield encoded(k + p, 0x80)
    for k in off:
        yield encoded(k, 0x80)


def g2_encodings():
    p = BLS_P
    zero = bytes(96)
    yield G2
    yield bytes([G2[0] ^ 0x20]) + G2[1:]
    for flags in range(0, 256, 32):
        yield bytes([flags]) + zero[1:]
        yield bytes([flags | G2[0] & 0x1F]) + G2[1:]
    yield b"\xc0" + zero[1:95] + b"\x01"
    yield b"\xc0\x01" + zero[2:]
    yield b"\xe0" + zero[1:95] + b"\x01"
    c1 = int.from_bytes(G2[:48], "big") & (1 << 381) - 1
    c0 = int.from_bytes(G2[48:], "big")
    flags = G2[0] & 0xE0
    for multiple in [1, 2, 8]:
        if c0 + multiple * p < 1 << 384:
            yield encoded(c1, flags) + (c0 + multiple * p).to_bytes(48, "big")
    yield encoded(c1, flags) + p.to_bytes(48, "big")
    yield encoded(p, 0x80) + c0.to_bytes(48, "big")
    yield encoded(p + 1, 0x80) + c0.to_bytes(48, "big")
    yield encoded((1 << 381) - 1, 0x80) + b"\xff" * 48
    # x = k and x = k u: on the curve y^2 = x^3 + 4(1 + u) or not; on it, outside the subgroup.
    squares, non_squares = [], []
    for k in range(1, 40):
        for x0, x1 in [(k, 0), (0, k)]:
            a0 = x0**3 - 3 * x0 * x1 * x1 + 4
            a1 = 3 * x0 * x0 * x1 - x1**3 + 4
            (squares if g2_square(a0 % p, a1 % p) else non_squares).append((x0, x1))
    for x0, x1 in squares[:3]:
        for flag in [0x80, 0xA0]:
            yield encoded(x1, flag) + x0.to_bytes(48, "big")
        yield encoded(x1, 0x80) + (x0 + p).to_bytes(48, "big")
        yield encoded(x1 + p, 0x80) + x0.to_bytes(48, "big")
    for x0, x1 in non_squares[:2]:
        yield encoded(x1, 0x80) + x0.to_bytes(48, "big")


SCALARS = [0, 1, -1, 2, 3, -3, 255, P63, -P63, P64, BLS_R - 1, BLS_R, BLS_R + 1, -BLS_R, 2 * BLS_R,
           2**255, 2**256 - 1, 2**512 + 3, 2**4095 - 1, 2**4095, -(2**4095), -(2**4095) - 1, 2**8000,
           -(2**8000)]


def bls_cases():
    for curve, generator, encodings in [("G1", G1, g1_encodings()), ("G2", G2, g2_encodings())]:
        prefix = f"bls12_381_{curve}_"
        point = app(prefix + "uncompress", bs(generator))
        neg = app(prefix + "neg", point)
        double = app(prefix + "add", point, point)
        five = app(prefix + "scalarMul", num(5), point)
        zero = app(prefix + "uncompress", bs(b"\xc0" + bytes(len(generator) - 1)))
        infinity = app(prefix + "add", point, neg)
        hashed = app(prefix + "hashToGroup", bs(b"message"), bs(b"tag"))
        points = [point, neg, double, five, zero, infinity, hashed]
        for encoding in encodings:
            yield prefix + "uncompress", app(prefix + "uncompress", bs(encoding))
        for length in [0, 1, len(generator) - 1, len(generator) + 1, 2 * len(generator)]:
            yield prefix + "uncompress", app(prefix + "uncompress", bs((generator * 2)[:length]))
        for a in points:
            yield prefix + "neg", app(prefix + "neg", a)
            yield prefix + "compress", app(prefix + "compress", a)
            for b in [point, neg, zero, a, double]:
                yield prefix + "add", app(prefix + "add", a, b)
                yield prefix + "equal", app(prefix + "equal", a, b)
        for scalar in SCALARS:
            yield prefix + "scalarMul", app(prefix + "scalarMul", num(scalar), point)
        for scalar in [0, 1, 7, BLS_R, -(2**4095), 2**4095]:
            for a in [zero, infinity, hashed, double]:
                yield prefix + "scalarMul", app(prefix + "scalarMul", num(scalar), a)
        for message in [b"", b"a", pattern(31), pattern(32), pattern(33), pattern(64), pattern(128),
                        pattern(1000)]:
            yield prefix + "hashToGroup", app(prefix + "hashToGroup", bs(message), bs(b"tag"))
        for length in [0, 1, 8, 43, 128, 254, 255, 256, 300]:
            yield prefix + "hashToGroup", app(prefix + "hashToGroup", bs(b"message"), bs(pattern(length, 3)))
        yield prefix + "hashToGroup", app(prefix + "hashToGroup", bs(b""), bs(b""))
        yield from msm_cases(curve, [point, neg, double, five, zero, infinity, hashed])
    g1 = app("bls12_381_G1_uncompress", bs(G1))
    g2 = app("bls12_381_G2_uncompress", bs(G2))
    g1_zero = app("bls12_381_G1_uncompress", bs(b"\xc0" + bytes(47)))
    g2_zero = app("bls12_381_G2_uncompress", bs(b"\xc0" + bytes(95)))

    def g1_times(k):
        return app("bls12_381_G1_scalarMul", num(k), g1)

    def g2_times(k):
        return app("bls12_381_G2_scalarMul", num(k), g2)

    def miller(a, b):
        return app("bls12_381_millerLoop", a, b)

    def verify(a, b):
        return app("bls12_381_finalVerify", a, b)

    loops = {
        "gg": miller(g1, g2), "ab": miller(g1_times(3), g2_times(5)), "15": miller(g1_times(15), g2),
        "15b": miller(g1, g2_times(15)), "zg": miller(g1_zero, g2), "gz": miller(g1, g2_zero),
        "zz": miller(g1_zero, g2_zero), "sum": miller(app("bls12_381_G1_add", g1, app("bls12_381_G1_neg", g1)), g2),
        "neg": miller(app("bls12_381_G1_neg", g1), g2),
    }
    for a in loops:
        for b in loops:
            yield "bls12_381_finalVerify", verify(loops[a], loops[b])
    for a, b in [("gg", "zg"), ("ab", "15"), ("neg", "gg"), ("zz", "gg")]:
        product = app("bls12_381_mulMlResult", loops[a], loops[b])
        for c in ["gg", "zg", "15", "neg"]:
            yield "bls12_381_mulMlResult", verify(product, loops[c])
    yield "bls12_381_mulMlResult", verify(app("bls12_381_mulMlResult", loops["ab"], loops["neg"]),
                                          miller(g1_times(14), g2))
    yield "bls12_381_millerLoop", verify(miller(app("bls12_381_G1_hashToGroup", bs(b"m"), bs(b"t")), g2),
                                         miller(g1, app("bls12_381_G2_hashToGroup", bs(b"m"), bs(b"t"))))


def msm_cases(curve, points):
    name = f"bls12_381_{curve}_multiScalarMul"
    element = f"bls12_381_{curve}_element"
    point, neg, double, five, zero, infinity, hashed = points

    def elements(items):
        term = f"(con (list {element}) [])"
        for item in reversed(items):
            term = app("mkCons", item, term)
        return term

    def msm(scalars, items):
        return app(name, con_list("integer", [str(s) for s in scalars]), elements(items))

    cases = [([], []), ([1], []), ([], [point]), ([1], [point]), ([0], [point]), ([BLS_R], [point]),
             ([5], [zero]), ([5], [infinity]), ([-3], [point]), ([1, 2], [point, hashed]),
             ([1], [point, hashed]), ([1, 2, 3], [point]), ([3, 3], [point, neg]), ([1, 1], [point, point]),
             ([2, 0, 7], [zero, hashed, five]), ([BLS_R - 1, 1], [point, point]),
             ([2**4095 - 1], [point]), ([2**4095], [point]), ([-(2**4095)], [point]), ([-(2**4095) - 1], [point]),
             ([1, 2**4095], [point]), ([2**4095, 1], [point]), ([1, 2**4095], [point, double]),
             ([2**8000], [zero]), ([7, -7], [hashed, hashed])]
    for scalars, items in cases:
        yield name, msm(scalars, items)
    rng = random.Random(1)
    multiples = [app(f"bls12_381_{curve}_scalarMul", num(rng.randrange(1, BLS_R)), point) for _ in range(12)]
    for count in [2, 3, 4, 8, 12]:
        yield name, msm([rng.randrange(-BLS_R, BLS_R) for _ in range(count)], multiples[:count])
        yield name, msm([rng.randrange(-(2**4095), 2**4095) for _ in range(count)], multiples[:count])
        yield name, msm([rng.randrange(0, 4) for _ in range(count)], multiples[:count])
    for count in [15, 16, 40]:  # plutigo.patch: Pippenger's method for G1 from 16 points
        yield name, msm([rng.randrange(BLS_R) for _ in range(count)],
                        [multiples[i % 12] for i in range(count)])
    many = [point, neg, double, zero, infinity, hashed] * 4  # equal and opposite points in buckets
    scalars = [0, 1, -1, 2, BLS_R, BLS_R - 1, 2**4095, -(2**4095)]
    yield name, msm([rng.choice(scalars) for _ in many], many)
    yield name, msm([3] * 20, [point] * 20)
    yield name, msm([1, -1] * 10, [point, point] * 10)


def conversion_cases():
    sizes = [0, 1, 2, 7, 8, 9, 32, 8191, 8192, 8193, -1, -8, -8192, P63, P64, -P63, -P64, 2**70]
    for endianness in [True, False]:
        for size in sizes:
            for value in [0, 1, 256, -1]:
                yield "integerToByteString", app("integerToByteString", boolean(endianness), num(size), num(value))
        for size in [0, 8, 9, 8192]:
            for value in [255, 2**64 - 1, 2**64, 2**65535, 2**65536 - 1, 2**65536, -(2**65536)]:
                yield "integerToByteString", app("integerToByteString", boolean(endianness), num(size), num(value))
        for content in [b"", b"\x00", b"\x00\x01", b"\x01\x00", b"\xff" * 8, b"\xff" * 9,
                        bytes(100) + b"\x01", b"\x01" + bytes(100), pattern(1000), b"\xff" * 8192,
                        b"\xff" * 8193, pattern(10000)]:
            yield "byteStringToInteger", app("byteStringToInteger", boolean(endianness), bs(content))


def bit_cases():
    operands = [b"", b"\x0f", b"\xf0\x0f", pattern(8), pattern(9, 13), pattern(100, 17)]
    for name in ["andByteString", "orByteString", "xorByteString"]:
        for padding in [True, False]:
            for a in operands:
                for b in operands[::2]:
                    yield name, app(name, boolean(padding), bs(a), bs(b))
    for content in operands + [pattern(4097)]:
        yield "complementByteString", app("complementByteString", bs(content))
        yield "countSetBits", app("countSetBits", bs(content))
        yield "findFirstSetBit", app("findFirstSetBit", bs(content))
    for content in [bytes(1), bytes(9), b"\x80" + bytes(8), bytes(8) + b"\x01", b"\x01" + bytes(100),
                    b"\xff" * 16, bytes(1000) + b"\x10" + bytes(1000)]:
        yield "countSetBits", app("countSetBits", bs(content))
        yield "findFirstSetBit", app("findFirstSetBit", bs(content))
    for content in [b"", b"\x81", pattern(2), pattern(100)]:
        bits = 8 * len(content)
        for index in [-P64, -P63 - 1, -P63, -1, 0, 7, 8, bits - 1, bits, 2**31, P63 - 1, P63, P64]:
            yield "readBit", app("readBit", bs(content), num(index))
    sources = [b"", b"\x00", pattern(3), pattern(4096), pattern(4097)]
    for content in sources:
        bits = 8 * len(content)
        for indices in [[], [0], [bits - 1], [bits], [-1], [0, 0, 1, 1], [1, bits, 2], [P63], [P64], [-P63 - 1],
                        [3, 3, 3]]:
            for value in [True, False]:
                if value or indices in ([0, 0, 1, 1], [1, bits, 2], []):
                    yield "writeBits", app("writeBits", bs(content), con_list("integer", map(str, indices)),
                                           boolean(value))
    consed = app("mkCons", num(1), app("mkCons", num(9), con_list("integer", [])))
    yield "writeBits", app("writeBits", bs(b"\x00\x00"), consed, boolean(True))
    yield "writeBits", app("writeBits", bs(b"\x00"), con_list("data", []), boolean(True))
    yield "writeBits", app("writeBits", bs(b"\x00"), con_list("bool", ["True"]), boolean(True))
    for size in [0, 1, 2, 63, 64, 65, 8191, 8192, 8193, -1, -8192, P63 - 1, P63, P64, -P64, 2**70]:
        for byte in [0, 255]:
            yield "replicateByte", app("replicateByte", num(size), num(byte))
    for size in [0, 10, 8193, 2**70, -1]:
        for byte in [-1, 256, P64, -P64]:
            yield "replicateByte", app("replicateByte", num(size), num(byte))
    for content in [b"", b"\x81", bytes.fromhex("ebfc"), pattern(5), pattern(100)]:
        bits = 8 * len(content)
        shifts = [0, 1, -1, 4, -4, 7, -7, 8, -8, 9, -9, 16, -16, bits - 1, 1 - bits, bits, -bits,
                  bits + 1, -bits - 1, 2 * bits + 3, P63 - 1, -P63, P63, -P63 - 1, P64, -P64, 2**200]
        for shift in shifts:
            yield "shiftByteString", app("shiftByteString", bs(content), num(shift))
            yield "rotateByteString", app("rotateByteString", bs(content), num(shift))
    for shift in [3, -3, 8, 8001]:
        yield "shiftByteString", app("shiftByteString", bs(pattern(1024, 13)), num(shift))
        yield "rotateByteString", app("rotateByteString", bs(pattern(1024, 13)), num(shift))


def expmod_cases():
    moduli = [1, 2, 3, 5, 12, 2**64, 2**64 + 13, 2**127 - 1, 2**1024 - 1, 2**8191 - 1]
    bases = [0, 1, -1, 2, -2, 3, 6, 10**20, -(10**20), 2**1023 + 5]
    exponents = [0, 1, -1, 2, -2, 3, 65537, -65537, 2**64 - 1]
    rng = random.Random(2)
    cases = [(b, e, m) for b in bases[:7] for e in exponents[:6] for m in moduli[:5]]
    cases = rng.sample(cases, 80)
    cases += [(rng.choice(bases), rng.choice(exponents), rng.choice(moduli[5:])) for _ in range(40)]
    for m in [0, -1, -5, 2**8191, 2**8192, -(2**8192)]:
        cases += [(2, 3, m), (0, -1, m), (2, -1, m)]
    for b, e in [(2**8191 - 1, 3), (-(2**8191), 3), (2**8191, 3), (-(2**8191) - 1, 3), (3, 2**8191 - 1),
                 (3, -(2**8191)), (3, 2**8191), (3, -(2**8191) - 1)]:
        cases += [(b, e, 1), (b, e, 7), (b, e, 2**64 + 13)]
    cases += [(0, 0, 1), (0, -1, 1), (0, -1, 2), (0, 0, 7), (0, 5, 7), (2, -1, 4), (6, -1, 9), (5, 0, 7),
              (3**500, 3**300, 2**4000 + 1), (7, 2**2000 - 1, 2**3000 + 7), (2, -(2**1000), 3**600)]
    for b, e, m in cases:
        yield "expModInteger", app("expModInteger", num(b), num(e), num(m))


def array_cases():
    arrays = {
        "integer": ["1", "2", "3"], "data": [i_data(1), list_data()], "bytestring": [],
        "(list integer)": ["[1]", "[]"], "(pair bool unit)": ["(True, ())"], "string": ['"a"'],
    }
    for kind, items in arrays.items():
        value = f"(con (array {kind}) [{', '.join(items)}])"
        yield "lengthOfArray", app("lengthOfArray", value)
        for index in [-P64, -P63 - 1, -1, 0, 1, len(items) - 1, len(items), P63 - 1, P63, P64]:
            yield "indexArray", app("indexArray", value, num(index))
    for label, value in lists().items():
        array = app("listToArray", value)
        yield "listToArray", array
        yield "lengthOfArray", app("lengthOfArray", array)
        yield "indexArray", app("indexArray", array, num(1))
    yield "lengthOfArray", app("lengthOfArray", app("listToArray", con_list("integer", [str(i) for i in range(64)])))
    yield "listToArray", app("listToArray", num(1))
    yield "lengthOfArray", app("lengthOfArray", con_list("integer", ["1"]))


def value_text(entries):
    return "(con value [" + ", ".join(
        f"(#{c.hex()}, [{', '.join(f'(#{t.hex()}, {q})' for t, q in tokens)}])" for c, tokens in entries) + "])"


def value_cases():
    top, bottom = 2**127 - 1, -(2**127)
    key32 = bytes(32)
    empty = value_text([])
    values = [
        empty,
        value_text([(b"\xaa", [(b"\xbb", 5)])]),
        value_text([(b"", [(b"", 1)])]),
        value_text([(b"\xaa", [(b"", 5), (b"\x01", -5)]), (b"\xbb", [(b"", 1)])]),
        value_text([(b"\xaa", [(b"\xbb", top)])]),
        value_text([(b"\xaa", [(b"\xbb", bottom)])]),
        value_text([(b"\xaa", [(b"\xbb", -5)])]),
        value_text([(key32, [(key32, 7)])]),
        value_text([(bytes([i]), [(bytes([j]), i + j + 1) for j in range(5)]) for i in range(9)]),
    ]
    for value in values:
        yield "valueData", app("valueData", value)
        yield "unValueData", app("unValueData", app("valueData", value))
        for other in values:
            yield "unionValue", app("unionValue", value, other)
            yield "valueContains", app("valueContains", value, other)
        for factor in [0, 1, -1, 2, 2**126, 2**127, bottom, 2**128, 10**50]:
            yield "scaleValue", app("scaleValue", num(factor), value)
    keys = [b"", b"\xaa", b"\xbb", key32, bytes(33)]
    for policy in keys:
        for token in [b"", b"\xbb", bytes(33)]:
            for value in [values[1], values[3], empty]:
                yield "lookupCoin", app("lookupCoin", bs(policy), bs(token), value)
    for policy, token in [(b"\xaa", b"\xbb"), (b"\xaa", b"new"), (b"new", b""), (bytes(33), b""),
                          (b"", bytes(33)), (key32, key32), (bytes(1000), b"")]:
        for amount in [0, 1, -5, top, top + 1, bottom, bottom - 1]:
            for value in [values[1], values[4], empty]:
                yield "insertCoin", app("insertCoin", bs(policy), bs(token), num(amount), value)
    large = value_text([(i.to_bytes(2, "big"), [(j.to_bytes(2, "big"), 1) for j in range(40)]) for i in range(50)])
    # plutigo.patch: insertCoin keeps its result in a tree, which the other builtins read.
    rng = random.Random(2)
    chain_keys = [b"", b"\x00", b"\x01", b"\x02", b"\xaa", b"\xfe", key32, (25).to_bytes(2, "big")]
    for index in range(80):
        chain = large if index % 10 == 0 else rng.choice([empty, values[1], values[3], values[8]])
        for _ in range(rng.randrange(1, 14)):
            amount = rng.choice([0, 0, 0, 1, 2, 3, -1, top])
            policy, token = rng.choice(chain_keys), rng.choice(chain_keys)
            chain = app("insertCoin", bs(policy), bs(token), num(amount), chain)
        policy, token = rng.choice(chain_keys), rng.choice(chain_keys)
        other = rng.choice(values)
        yield "insertCoin", chain
        yield "valueData", app("valueData", chain)
        yield "lookupCoin", app("lookupCoin", bs(policy), bs(token), chain)
        yield "unionValue", app("unionValue", chain, other)
        yield "valueContains", app("valueContains", chain, other)
        yield "valueContains", app("valueContains", other, chain)
        yield "valueContains", app("valueContains", chain, chain)
        yield "scaleValue", app("scaleValue", num(3), chain)
        # The value that an insert started from does not change.
        kept = app("insertCoin", bs(policy), bs(token), num(9), "v")
        for consumer in [app("lookupCoin", bs(policy), bs(token), "v"), app("valueData", "v")]:
            yield "insertCoin", f"[(lam v [(lam w {consumer}) {kept}]) {chain}]"
    yield "valueData", app("valueData", large)
    yield "lookupCoin", app("lookupCoin", bs((25).to_bytes(2, "big")), bs((39).to_bytes(2, "big")), large)
    yield "unionValue", app("unionValue", large, large)
    yield "valueContains", app("valueContains", large, values[2])
    yield "scaleValue", app("scaleValue", num(-3), large)
    yield "unValueData", app("unValueData", app("valueData", large))
    ok = (b_data(b"a"), map_data((b_data(b"t"), i_data(1))))
    for item in [
        map_data(), map_data(ok), map_data((b_data(b""), map_data((b_data(b""), i_data(top))))),
        map_data((b_data(b"a"), map_data())), map_data(ok, ok), map_data((b_data(b"b"), ok[1]), ok),
        map_data((b_data(b"a"), map_data((b_data(b"u"), i_data(1)), (b_data(b"t"), i_data(1))))),
        map_data((b_data(b"a"), map_data((b_data(b"t"), i_data(1)), (b_data(b"t"), i_data(2))))),
        map_data((b_data(b"a"), map_data((b_data(b"t"), i_data(0))))),
        map_data((b_data(b"a"), map_data((b_data(b"t"), i_data(top + 1))))),
        map_data((b_data(b"a"), map_data((b_data(b"t"), i_data(bottom - 1))))),
        map_data((b_data(b"a"), map_data((b_data(b"t"), i_data(bottom))))),
        map_data((b_data(bytes(33)), ok[1])), map_data((b_data(b"a"), map_data((b_data(bytes(33)), i_data(1))))),
        map_data((b_data(bytes(32)), map_data((b_data(bytes(32)), i_data(1))))),
        map_data((i_data(1), ok[1])), map_data((b_data(b"a"), i_data(1))),
        map_data((b_data(b"a"), list_data())), map_data((b_data(b"a"), map_data((i_data(1), i_data(1))))),
        map_data((b_data(b"a"), map_data((b_data(b"t"), b_data(b""))))), list_data(), i_data(1),
        constr_data(0, map_data(ok)),
    ]:
        yield "unValueData", app("unValueData", data(item))
    for count in [40000, 40001]:
        entries = [(i.to_bytes(4, "big"), [(b"", 1)]) for i in range(count)]
        yield "valueData", app("lengthOfByteString", app("serialiseData", app("valueData", value_text(entries))))
    for name in ["valueData", "lookupCoin", "scaleValue"]:
        if name == "valueData":
            yield name, app(name, data(map_data()))
        elif name == "lookupCoin":
            yield name, app(name, bs(b""), bs(b""), data(map_data()))
        else:
            yield name, app(name, num(1), data(map_data()))


def case_cases():
    """case on built-in constants (PV11) and on constructed values."""
    one, two, three = num(1), num(2), num(3)
    scrutinees = {
        "True": boolean(True), "False": boolean(False), "()": UNIT, "0": num(0), "1": num(1), "2": num(2),
        "-1": num(-1), "2^64": num(P64), "[]": con_list("integer", []), "[1]": con_list("integer", ["1"]),
        "pair": "(con (pair integer integer) (1, 2))", "bytes": bs(b""), "data": data(i_data(0)),
    }
    for label, scrutinee in scrutinees.items():
        for branches in [[], [one], [one, two], [one, two, three]]:
            yield "case", f"(case {scrutinee} {' '.join(branches)})"
        if label in ("[1]", "pair", "[]"):
            yield "case", f"(case {scrutinee} (lam h (lam t h)) {two})"
    for branches in [1, 2, 3]:
        for tag in [0, 1, 2, P64 - 1]:
            fields = "(con integer 7) (con integer 8)"
            body = " ".join("(lam a (lam b (lam c c)))" if i == 2 else "(lam a (lam b b))" for i in range(branches))
            yield "case", f"(case (constr {tag} {fields}) {body})"
    yield "case", "(case (constr 0) (con integer 5))"
    yield "case", "(constr 0 (con integer 1))"


# One valid argument list per builtin.
def samples():
    g1 = app("bls12_381_G1_uncompress", bs(G1))
    g2 = app("bls12_381_G2_uncompress", bs(G2))
    ml = app("bls12_381_millerLoop", g1, g2)
    i1, i2, b1, s1 = num(1), num(2), bs(b"\x01\x02"), text("ab")
    d1, ints, datas = data(i_data(1)), con_list("integer", ["1"]), con_list("data", [i_data(1)])
    pairs = con_list("(pair data data)", ["(I 1, I 2)"])
    array, value = "(con (array integer) [1, 2])", value_text([(b"a", [(b"t", 1)])])
    key, message = bs(bytes(32)), bs(b"m")
    result = {}
    for names, arguments in [
        (NAMES[:10], [i1, i2]),
        (["appendByteString", "equalsByteString", "lessThanByteString", "lessThanEqualsByteString"], [b1, b1]),
        (["consByteString"], [i1, b1]), (["sliceByteString"], [i1, i1, b1]), (["lengthOfByteString"], [b1]),
        (["indexByteString", "readBit", "shiftByteString", "rotateByteString"], [b1, i1]),
        (HASHES + ["complementByteString", "countSetBits", "findFirstSetBit", "decodeUtf8", "bData"], [b1]),
        (["verifyEd25519Signature"], [key, message, bs(bytes(64))]),
        (["verifyEcdsaSecp256k1Signature"], [bs(b"\x02" + bytes(31) + b"\x01"), bs(bytes(32)), bs(bytes(64))]),
        (["verifySchnorrSecp256k1Signature"], [bs(bytes(31) + b"\x01"), message, bs(bytes(64))]),
        (["appendString", "equalsString"], [s1, s1]), (["encodeUtf8"], [s1]),
        (["ifThenElse"], [boolean(True), i1, i2]), (["chooseUnit"], [UNIT, i1]), (["trace"], [s1, i1]),
        (["fstPair", "sndPair"], ["(con (pair integer integer) (1, 2))"]),
        (["chooseList"], [ints, i1, i2]), (["mkCons"], [i1, ints]), (["headList", "tailList", "nullList"], [ints]),
        (["chooseData"], [d1, i1, i1, i1, i1, i1]), (["constrData"], [i1, datas]), (["mapData"], [pairs]),
        (["listData"], [datas]), (["iData"], [i1]),
        (["unConstrData", "unMapData", "unListData", "unIData", "unBData", "serialiseData"], [d1]),
        (["equalsData", "mkPairData"], [d1, d1]), (["mkNilData", "mkNilPairData"], [UNIT]),
        (["bls12_381_G1_add", "bls12_381_G1_equal"], [g1, g1]), (["bls12_381_G1_neg", "bls12_381_G1_compress"], [g1]),
        (["bls12_381_G1_scalarMul"], [i2, g1]), (["bls12_381_G1_uncompress"], [bs(G1)]),
        (["bls12_381_G1_hashToGroup", "bls12_381_G2_hashToGroup"], [message, message]),
        (["bls12_381_G2_add", "bls12_381_G2_equal"], [g2, g2]), (["bls12_381_G2_neg", "bls12_381_G2_compress"], [g2]),
        (["bls12_381_G2_scalarMul"], [i2, g2]), (["bls12_381_G2_uncompress"], [bs(G2)]),
        (["bls12_381_millerLoop"], [g1, g2]), (["bls12_381_mulMlResult", "bls12_381_finalVerify"], [ml, ml]),
        (["integerToByteString"], [boolean(True), num(8), i1]), (["byteStringToInteger"], [boolean(True), b1]),
        (["andByteString", "orByteString", "xorByteString"], [boolean(True), b1, b1]),
        (["writeBits"], [b1, ints, boolean(True)]), (["replicateByte"], [i2, i1]), (["expModInteger"], [i2, i2, num(7)]),
        (["dropList"], [i1, ints]), (["lengthOfArray"], [array]), (["listToArray"], [ints]), (["indexArray"], [array, i1]),
        (["bls12_381_G1_multiScalarMul"], [ints, app("mkCons", g1, con_list("bls12_381_G1_element", []))]),
        (["bls12_381_G2_multiScalarMul"], [ints, app("mkCons", g2, con_list("bls12_381_G2_element", []))]),
        (["insertCoin"], [b1, b1, i1, value]), (["lookupCoin"], [b1, b1, value]),
        (["unionValue", "valueContains"], [value, value]), (["valueData"], [value]),
        (["unValueData"], [data(map_data())]), (["scaleValue"], [i2, value]),
    ]:
        for name in names:
            result[name] = arguments
    assert set(result) == set(NAMES), set(NAMES) ^ set(result)
    return result


KINDS = [num(1), bs(b"\x00"), text("a"), UNIT, boolean(True), "(con (list integer) [1])", "(con (list bool) [])",
         "(con (list data) [])", "(con (list (pair data data)) [])", "(con (pair integer integer) (1, 2))",
         data("I 1"), data("List []"), "(con (array integer) [1])", "(con value [])", "(lam x x)",
         f"(delay {UNIT})", "(constr 0)", "(builtin addInteger)"]


def type_cases():
    """Each argument of each builtin replaced by each kind of value, and the same value given
    to a builtin that stays partial: the ledger checks no argument before the last one."""
    for name, arguments in samples().items():
        for position in range(len(arguments)):
            for kind in KINDS:
                yield name, app(name, *arguments[:position], kind, *arguments[position + 1:])
        if len(arguments) > 1:
            for kind in KINDS:
                yield name, f"[(lam x {UNIT}) [{builtin(name)} {kind}]]"


class Handmade:
    """builtin applied to copies of one Data constant in a CBOR form that textual uplc cannot
    write. The check of the result is made of FLAT too."""

    def __init__(self, name, copies, content):
        self.name, self.copies, self.content = name, copies, content

    def program(self, result=None):
        bits = Bits().add(1, 8).add(0, 8).add(0, 8)
        if result is None:
            self.term(bits)
        else:
            kind, value = parse_constant(result)
            # (force [[[(force (builtin ifThenElse)) condition] (delay (con unit ()))] (delay (error))])
            bits.add(5, 4).add(3, 4).add(3, 4).add(3, 4)
            bits.add(5, 4).add(7, 4).add(NAMES.index("ifThenElse"), 7)
            if kind == "bytestring":
                bits.add(3, 4).add(3, 4).add(7, 4).add(NAMES.index("equalsByteString"), 7)
                self.term(bits)
                bits.add(4, 4).add(1, 1).add(1, 4).add(0, 1).chunks(bytes.fromhex(value[1:]))
            else:
                assert kind == "bool" and value == "True", result
                self.term(bits)
            bits.add(1, 4).add(4, 4).add(1, 1).add(3, 4).add(0, 1)
            bits.add(1, 4).add(6, 4)
        return bits.done()

    def term(self, bits):
        for _ in range(self.copies):
            bits.add(3, 4)
        bits.add(7, 4).add(NAMES.index(self.name), 7)
        for _ in range(self.copies):
            bits.add(4, 4).add(1, 1).add(8, 4).add(0, 1).chunks(self.content)


def flat_data_cases():
    """serialiseData and equalsData of Data constants in unusual CBOR forms."""
    forms = [
        "80", "9fff", "81 01", "9f01ff", "a0", "bfff", "a10102", "bf0102ff", "d87980", "d8799fff",
        "d87981 01", "d8799f01ff", "d9050080", "d866820080", "d866 9f 00 80 ff", "d866 82 1bffffffffffffffff 80",
        "5f41614162ff", "5fff", "c240", "c24101", "c2 4100", "c340", "c34101", "c249 01 0000000000000000",
        "c25f 4101 4100 ff", "1800", "1900 01", "1a00000001", "1b0000000000000001", "3800",
        "1bffffffffffffffff", "3bffffffffffffffff", "c249 00 ffffffffffffffff", "d9007980",
        "5840" + "61" * 64, "5f5840" + "61" * 64 + "5840" + "62" * 64 + "ff",
    ]
    for form in forms:
        yield Handmade("serialiseData", 1, bytes.fromhex(form))
        yield Handmade("equalsData", 2, bytes.fromhex(form))


def cases():
    for generator in [integer_cases, bytestring_cases, hash_cases, signature_cases, string_cases, list_cases,
                      data_cases, bls_cases, conversion_cases, bit_cases, expmod_cases, array_cases,
                      value_cases, case_cases]:
        for name, term in generator():
            yield name, term, CONFIGS
    for handmade in flat_data_cases():
        yield handmade.name, handmade, CONFIGS
    # The order of the checks depends on the semantics variant, so one configuration of each.
    variants = [CONFIGS[1], CONFIGS[3], CONFIGS[6], CONFIGS[9], CONFIGS[11]]
    for name, term in type_cases():
        yield name, term, variants


# Differences that change no verdict, with the reason.
EXPLAINED = [
    (re.compile(r"\(builtin (?:integerToByteString\) \(con bool \w+|replicateByte)\) \(con integer -"),
     lambda release, reason: release < 171 and re.fullmatch(
         r"uplc (?:failure|exhausted) .*, library (?:failure|exhausted) .*", reason),
     "a negative length: plutus 1.36 and 1.45 charge a negative number of words before they fail, "
     "the library the magnitude; the script fails in both"),
]


def explanation(release, program, reason):
    for pattern, applies, why in EXPLAINED:
        if pattern.search(program) and applies(release, reason):
            return why
    return None


# Evaluation.

def cbor_head(major, value):
    if value < 24:
        return bytes([major << 5 | value])
    for code, size in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if value < 1 << 8 * size:
            return bytes([major << 5 | code]) + value.to_bytes(size, "big")
    raise ValueError(value)


def cbor_array(numbers):
    return cbor_head(4, len(numbers)) + b"".join(
        cbor_head(0, n) if n >= 0 else cbor_head(1, -1 - n) for n in numbers)


def parameter_names():
    """The cost model parameter names of PlutusV1, V2 and V3 in ledger order."""
    source = (ROOT / "pkg/bfnetwork/names.blood").read_text()
    names = {}
    for language in (1, 2, 3):
        body = re.search(rf"const PLUTUS_V{language}: \[str; \d+\] = \[(.*?)^\]", source, re.S | re.M)[1]
        names[language] = re.findall(r'"([^"]+)"', body)
    return names


class Library:
    def __init__(self, directory):
        path = directory / "libmarrow_plutus.so"
        function = ctypes.CDLL(str(path)).marrow_plutus_eval
        function.restype = ctypes.c_int32
        pointer = ctypes.POINTER(ctypes.c_int64)
        function.argtypes = [ctypes.c_uint32] * 3 + [ctypes.c_char_p, ctypes.c_size_t] * 3 + [
            ctypes.c_int64] * 3 + [pointer, pointer]
        self.function = function

    def evaluate(self, release, language, protocol, program, costs):
        cpu, memory = ctypes.c_int64(), ctypes.c_int64()
        status = self.function(release, language, protocol, program, len(program), b"\x80", 1,
                               costs, len(costs), CPU, MEMORY, 120_000, ctypes.byref(cpu), ctypes.byref(memory))
        return status, (cpu.value, memory.value)


STATUS = ["ok", "exhausted", "failure", "bad cost model", "interrupted", "malformed input", "engine fault"]


class Reference:
    """The official evaluators, and the FLAT form of textual programs."""

    def __init__(self, directory):
        self.binaries = {version: directory / f"uplc-{version}/uplc" for version in
                         ["1.36.0.0", "1.45.0.0", "1.71.0.0"]}
        self.names = parameter_names()
        self.flats = {}

    def run(self, version, arguments, stdin):
        return subprocess.run([self.binaries[version], *arguments], input=stdin, capture_output=True, timeout=600)

    @functools.lru_cache(maxsize=None)
    def costs(self, version, variant, language):
        done = self.run(version, ["dump-cost-model", "-S", variant], b"")
        model = json.loads(done.stdout)
        unknown = [name for name in self.names[language] if name.startswith("cek") and name not in model]
        if unknown:
            raise SystemExit(f"uplc {version} -S {variant} has no {unknown}")
        # A parameter that this uplc lacks belongs to a builtin that no release of it runs.
        return cbor_array([model.get(name, 2**63 - 1) for name in self.names[language]])

    @functools.lru_cache(maxsize=None)
    def evaluate(self, version, variant, program):
        """(status, printed result, units used) of a FLAT program."""
        arguments = ["evaluate", "-S", variant, "-R", f"{CPU}:{MEMORY}", "--if", "flat"]
        done = self.run(version, arguments, program)
        out, err = done.stdout.decode(), done.stderr.decode()
        units = re.search(r"CPU budget:\s+(-?\d+)\s+Memory budget:\s+(-?\d+)", out if "CPU budget" in out else err)
        if units is None:  # uplc did not decode the program
            return "unreadable", err.strip()[-600:], (0, 0)
        # The library reports the units as int64.
        used = tuple(max(-2**63, min(2**63 - 1, limit - int(left)))
                     for limit, left in zip((CPU, MEMORY), units.groups()))
        if done.returncode == 0:
            return "ok", out[:out.index("CPU budget:")].strip(), used
        return ("exhausted" if "overspending" in out + err else "failure"), None, used

    @functools.lru_cache(maxsize=None)
    def flat(self, program):
        done = self.run("1.71.0.0", ["convert", "--if", "textual", "--of", "flat"], program.encode())
        return done.stdout if done.returncode == 0 else None


def program_of(term, version="1.0.0"):
    return f"(program {version} {term})"


def uses(term):
    return [NAMES.index(name) for name in re.findall(r"\(builtin (\w+)\)", term)]


def admitted(availability, release, language, protocol, tags, case_term):
    since = availability[str(release)][str(language)]
    if not all(tag < len(since) and 0 < since[tag] <= protocol for tag in tags):
        return False
    # constr and case are UPLC 1.1.0: PlutusV3, and every language of 1.71 from van Rossem.
    return not case_term or language == 3 or release == 171 and protocol >= 11


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("uplc", type=Path)
    parser.add_argument("--library", type=Path, default=ROOT / "pkg/plutus/lib")
    parser.add_argument("--jobs", type=int, default=len(os.sched_getaffinity(0)))
    parser.add_argument("--only", default="", help="a regular expression for the builtins")
    parser.add_argument("--shard", default="0/1", help="INDEX/COUNT: run that part of the runs")
    parser.add_argument("--skip", type=int, default=0, help="leave out the first runs of the shard, which an earlier run did")
    parser.add_argument("--report", type=Path, help="write the differences as JSON")
    options = parser.parse_args()

    availability = json.loads((ROOT / "native/plutus/testdata/availability.json").read_text())["releases"]
    reference, library = Reference(options.uplc), Library(options.library)

    jobs = []
    seen = set()
    for name, term, configs in cases():
        if options.only and not re.search(options.only, name):
            continue
        handmade = isinstance(term, Handmade)
        tags = [NAMES.index(term.name)] if handmade else uses(term)
        case_term = not handmade and ("(case " in term or "(constr " in term)
        program = term.program() if handmade else program_of(term, "1.1.0" if case_term else "1.0.0")
        for config in configs:
            release, language, protocol = config[:3]
            if not admitted(availability, release, language, protocol, tags, case_term):
                continue
            if (config, program) not in seen:
                seen.add((config, program))
                jobs.append((name, term, program, config))
    index, count = map(int, options.shard.split("/"))
    jobs = jobs[index::count][options.skip:]

    def check(job):
        name, term, program, config = job
        release, language, protocol, version, variant = config
        costs = reference.costs(version, variant, language)

        def encoded(script):
            if isinstance(script, bytes):
                return script
            flat = reference.flat(script)
            if flat is None:
                raise ValueError(f"uplc convert refuses {script[:2000]}")
            return flat

        script, flat = program, encoded(program)
        status, result, used = reference.evaluate(version, variant, flat)
        if release == 171 and protocol < 11 and name == "case" and "(case (con " in str(program):
            # plutus-ledger-api defaultCaserBuiltinFor: no case on constants before protocol 11.
            # The uplc tool has no protocol version.
            status, used = "failure", None
        elif status == "unreadable":
            status = "failure"  # a script that the release does not decode fails in phase 2
            unreadable.add((name, version))
        elif status == "ok" and isinstance(term, str) and not result.startswith("(con "):
            status = "failure" if language == 3 else "ok"  # only PlutusV3 reads the result
        elif status == "ok":
            # The result is compared inside a script, which must return unit.
            script = (term.program(result) if isinstance(term, Handmade)
                      else program_of(expect(term, result), program.split()[1]))
            flat = encoded(script)
            status, _, used = reference.evaluate(version, variant, flat)
            if status != "ok":
                return name, config, str(program), f"the generator's check of {result[:200]!r} ends with {status}"
        got, got_used = library.evaluate(release, language, protocol, flat, costs)
        # The library keeps a program decoded from its second use: the third run takes it.
        for use in ["second", "third"]:
            if (again := library.evaluate(release, language, protocol, flat, costs)) != (got, got_used):
                return (name, config, script if isinstance(script, str) else script.hex(),
                        f"the {use} run of the program gives {STATUS[again[0]]} {again[1]}, the first "
                        f"{STATUS[got]} {got_used}")
        if STATUS[got] != status or used is not None and got_used != used:
            return (name, config, script if isinstance(script, str) else script.hex(),
                    f"uplc {status} {used}, library {STATUS[got]} {got_used}")
        return None

    unreadable = set()
    def guarded(job):
        try:
            return check(job)
        except Exception as error:  # a case that the generator cannot handle is a difference too
            return job[0], job[3], str(job[2])[:2000], f"the generator failed: {error!r}"

    counts = Counter(job[0] for job in jobs)
    differences = defaultdict(list)
    explained = defaultdict(Counter)
    with concurrent.futures.ThreadPoolExecutor(options.jobs) as pool:
        for done, outcome in enumerate(pool.map(guarded, jobs, chunksize=1)):
            if outcome:
                name, config, program, reason = outcome
                why = explanation(config[0], program, reason)
                if why:
                    explained[why][name] += 1
                else:
                    differences[name].append(outcome[1:])
                    # At once, so that a run that is stopped still shows what it found.
                    print(f"difference: {name} {config} {reason} {str(program)[:400]}", file=sys.stderr, flush=True)
            if done % 2000 == 1999:
                print(f"{done + 1}/{len(jobs)} runs, {sum(map(len, differences.values()))} differences",
                      file=sys.stderr, flush=True)

    total = sum(map(len, differences.values()))
    print(f"{'builtin':36} {'runs':>6} {'differences':>11}")
    for name in sorted(counts, key=lambda n: NAMES.index(n) if n in NAMES else len(NAMES)):
        print(f"{name:36} {counts[name]:6} {len(differences.get(name, [])):11}")
    print(f"plutus builtins: {len(jobs)} runs of {len(seen)} in all shards, {total} differences")
    for version in sorted({v for _, v in unreadable}):
        print(f"uplc {version} decodes no script of some cases of: "
              f"{', '.join(sorted(n for n, v in unreadable if v == version))}")
    for why, names in explained.items():
        print(f"explained, {sum(names.values())} runs of {', '.join(sorted(names))}: {why}")
    for name, outcomes in differences.items():
        smallest = min(outcomes, key=lambda o: len(o[1]))
        configs = sorted({f"{c[0]} V{c[1]} pv{c[2]}" for c, _, _ in outcomes})
        print(f"\n{name}: {len(outcomes)} differences under {', '.join(configs)}; smallest:\n"
              f"  {smallest[2]}\n  {smallest[1]}")
    if options.report:
        options.report.write_text(json.dumps(
            {name: [{"config": list(c), "program": p, "reason": r} for c, p, r in outcomes]
             for name, outcomes in differences.items()}, indent=1))
    return 1 if total else 0


if __name__ == "__main__":
    sys.exit(main())
