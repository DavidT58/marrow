#!/usr/bin/env python3
"""Canonical UTxO sets at a fixed point of the stock reference node, for M3 parity checks.

    utxo.py dump --out FILE [--no-controls]   inside tools/reference/reference.py
    utxo.py normalize INPUT [--wrapped-plutus] [--out FILE]    CBOR, CBOR hex or JSON -> canonical
    utxo.py compare A B [--any-point]         status 0: same rows, 1: different, 2: error
    utxo.py summary INPUT

A canonical file is UTF-8 with LF line ends: the line "# marrow-utxo 1", optional header lines
"# key value", then one line per unspent output in txid byte order, then numeric index order.
compare refuses two files that name a different "network" or "point" (slot and header hash).
Seven tab-separated columns, lowercase hex, numbers without leading zeros:

    txid     64 hex digits
    index    decimal
    address  hex of the address bytes that the ledger keeps (Byron: its CBOR, not base58)
    coin     lovelace
    assets   - or policy.name=quantity,... in order of the policy bytes, then the name bytes
    datum    - or hash:H (a datum hash) or inline:H; H is BLAKE2b-256 of the datum CBOR
    script   - or L:H for a reference script, L = 0 native, 1-3 Plutus V1-V3; H is its
             BLAKE2b-224 script hash

The digest of a summary is BLAKE2b-256 over the rows, each with its LF. It compares two sets;
it is not a ledger or state hash.

dump asks the node for its whole UTxO set as CBOR and as JSON. It fails unless the tip stays
at the point of the lab, the two answers agree in all that the JSON keeps exactly (all but the
hash of a native reference script), and known outputs agree: the Byron genesis balances and
the public blocks of fixtures/txseq. For cardano-cli 10.1 (Prime), dump asks the node directly
for CBOR. That CLI adds a byte string around the Plutus program in JSON. Use --wrapped-plutus
to normalize a saved JSON answer from that release. Version 10.8 supplies unwrapped JSON
and CBOR hex instead of binary CBOR.
"""

import argparse
import binascii
import bisect
import collections
import hashlib
import heapq
import itertools
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
from decimal import Decimal
from pathlib import Path

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures" / "txseq"
BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
BECH32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
COLUMNS = ("txid", "index", "address", "coin", "assets", "datum", "script")
# Block offset, header offset and size, block CRC, header hash, slot or Byron epoch.
SECONDARY = struct.Struct(">QHHI32sQ")
HEADER = "# marrow-utxo 1"
ASSET = r"[0-9a-f]{56}\.(?:[0-9a-f]{2}){0,32}=[1-9][0-9]{0,19}"
ROW = re.compile(
    r"([0-9a-f]{64})\t(0|[1-9][0-9]{0,4})\t((?:[0-9a-f]{2})+)\t(0|[1-9][0-9]{0,19})\t"
    rf"(-|{ASSET}(?:,{ASSET})*)\t(-|(?:hash|inline):[0-9a-f]{{64}})\t(-|[0-3]:[0-9a-f]{{56}})")
# Text envelopes keep the script bytes. Only older JSON-native scripts
# describe the script instead of preserving its encoding.
JSON_KEYS = {"address", "value", "datum", "datumhash", "inlineDatum", "inlineDatumhash",
             "inlineDatumRaw", "referenceScript"}
PLUTUS = {"PlutusScriptV1": 1, "PlutusScriptV2": 2, "PlutusScriptV3": 3}
NATIVE = {"sig", "all", "any", "atLeast", "after", "before"}


class Bad(Exception):
    """An input that this tool cannot read exactly, or a check that failed."""


def blake2b(data):
    return hashlib.blake2b(data, digest_size=32).hexdigest()


# CBOR, as far as a ledger TxOut needs it. Items stay views of the original bytes, so a hash
# covers exactly what the node sent.

class Cbor:
    def __init__(self, data):
        self.data, self.at = memoryview(data), 0

    def take(self, size):
        if self.at + size > len(self.data):
            raise Bad(f"CBOR ends inside an item at byte {self.at}")
        self.at += size
        return self.data[self.at - size:self.at]

    def head(self):
        """Major type and argument; None for an indefinite length and for the break code."""
        byte = self.take(1)[0]
        major, info = byte >> 5, byte & 31
        if info < 24:
            return major, info
        if info < 28:
            return major, int.from_bytes(self.take(1 << (info - 24)), "big")
        if info == 31 and major in (2, 3, 4, 5, 7):
            return major, None
        raise Bad(f"reserved CBOR head {byte:#04x} at byte {self.at - 1}")

    def brk(self):
        """Consume a break code, if one is next."""
        found = self.at < len(self.data) and self.data[self.at] == 0xFF
        self.at += found
        return found

    def raw(self):
        """The bytes of the next item."""
        start, pending = self.at, [1]  # items left per open container, None if indefinite
        while pending:
            if pending[-1] is None and self.brk():
                pending.pop()
            else:
                if pending[-1] is not None:
                    pending[-1] -= 1
                major, value = self.head()
                if major == 7 and value is None:
                    raise Bad(f"stray CBOR break code at byte {self.at - 1}")
                if major in (2, 3) and value is not None:
                    self.take(value)
                elif major in (2, 3, 4):
                    pending.append(value)
                elif major == 5:
                    pending.append(None if value is None else 2 * value)
                elif major == 6:
                    pending.append(1)
            while pending and pending[-1] == 0:
                pending.pop()
        return self.data[start:self.at]

    def end(self):
        if self.at != len(self.data):
            raise Bad(f"{len(self.data) - self.at} bytes after a CBOR item")


def items(data, major):
    """The items of the array (major 4) or the keys and values of the map (5) that `data` is."""
    return list(iter_items(data, major))


def iter_items(data, major):
    reader = Cbor(data)
    found, count = reader.head()
    if found != major:
        raise Bad(f"CBOR major type {found}, expected {major}")
    if count is not None and major == 5:
        count *= 2
    seen = 0
    while seen < count if count is not None else not reader.brk():
        yield reader.raw()
        seen += 1
    reader.end()
    if major == 5 and seen % 2:
        raise Bad("a CBOR map with a key and no value")


def array(data, *lengths):
    parts = items(data, 4)
    if len(parts) not in lengths:
        raise Bad(f"a CBOR array of {len(parts)} items, expected {lengths}")
    return parts


def entries(data):
    # The whole ledger is one map. Do not build three lists of every key and value.
    parts = iter_items(data, 5)
    return zip(parts, parts, strict=True)


def fields(data):
    """A map with unsigned integer keys, each once."""
    found = {}
    for key, item in entries(data):
        key = uint(key)
        if key in found:
            raise Bad(f"CBOR map key {key} appears twice")
        found[key] = item
    return found


def uint(data, most=2**64 - 1):
    reader = Cbor(data)
    major, number = reader.head()
    reader.end()
    if major != 0 or number > most:
        raise Bad(f"not an unsigned integer up to {most}")
    return number


def bytestring(data, size=None):
    reader = Cbor(data)
    major, length = reader.head()
    if major != 2:
        raise Bad(f"CBOR major type {major}, expected a byte string")
    if length is None:
        chunks = []
        while not reader.brk():
            major, length = reader.head()
            if major != 2 or length is None:
                raise Bad("a chunk of a byte string is not a definite byte string")
            chunks.append(reader.take(length))
        content = b"".join(chunks)
    else:
        content = reader.take(length)
    reader.end()
    if size is not None and len(content) != size:
        raise Bad(f"a byte string of {len(content)} bytes, expected {size}")
    return content


def untag(data, tag):
    reader = Cbor(data)
    if reader.head() != (6, tag):
        raise Bad(f"expected CBOR tag {tag}")
    return reader.data[reader.at:]


# Ledger outputs

def assets_column(quantities):
    """The assets column of {(policy, name): quantity}."""
    return ",".join(f"{policy.hex()}.{name.hex()}={quantity}"
                    for (policy, name), quantity in sorted(quantities.items())) or "-"


def value(data):
    """Coin and the assets column of a ledger value."""
    if data[0] >> 5 == 0:
        return uint(data), "-"
    coin, multiasset = array(data, 2)
    quantities = {}
    for policy, names in entries(multiasset):
        policy = bytes(bytestring(policy, 28))
        for name, quantity in entries(names):
            asset = policy, bytes(bytestring(name))
            quantity = uint(quantity)
            if len(asset[1]) > 32 or asset in quantities or not quantity:
                raise Bad(f"asset {asset[1].hex()} is too long, repeated or zero")
            quantities[asset] = quantity
    return uint(coin), assets_column(quantities)


def datum_option(data):
    kind, item = array(data, 2)
    kind = uint(kind)
    if kind == 0:
        return "hash:" + bytestring(item, 32).hex()
    if kind == 1:
        return "inline:" + blake2b(bytestring(untag(item, 24)))
    raise Bad(f"unknown datum option {kind}")


def script_column(language, program):
    digest = hashlib.blake2b(bytes([language]), digest_size=28)
    digest.update(program)
    return f"{language}:{digest.hexdigest()}"


def script_ref(data):
    language, program = array(bytestring(untag(data, 24)), 2)
    language = uint(language)
    if language > 3:
        raise Bad(f"unknown script language {language}")
    # A Plutus program is a byte string; a native script is hashed as its item.
    return script_column(language, bytestring(program) if language else program)


def tx_out(data):
    """The columns address, coin, assets, datum and script of a ledger TxOut."""
    datum = script = "-"
    if data[0] >> 5 == 4:  # [address, value] or [address, value, datum hash]
        parts = array(data, 2, 3)
        if len(parts) == 3:
            datum = "hash:" + bytestring(parts[2], 32).hex()
    else:  # {0: address, 1: value, ? 2: datum option, ? 3: script reference}
        found = fields(data)
        if not {0, 1} <= found.keys() <= {0, 1, 2, 3}:
            raise Bad(f"TxOut map keys {sorted(found)}")
        parts = found[0], found[1]
        if 2 in found:
            datum = datum_option(found[2])
        if 3 in found:
            script = script_ref(found[3])
    coin, assets = value(parts[1])
    return bytestring(parts[0]).hex(), coin, assets, datum, script


def ordered(rows):
    rows.sort(key=lambda row: row[:2])
    for first, second in itertools.pairwise(rows):
        if first[:2] == second[:2]:
            raise Bad(f"{first[0]}#{first[1]} appears twice")
    return rows


def from_cbor(data):
    """The rows of a `query utxo` CBOR answer: a map of [txid, index] to TxOut."""
    rows = []
    for key, output in entries(data):
        txid, index = array(key, 2)
        rows.append((bytestring(txid, 32).hex(), uint(index, 0xFFFF), *tx_out(output)))
    return ordered(rows)


def input_keys(data):
    if data[0] >> 5 == 6:
        data = untag(data, 258)
    for item in items(data, 4):
        txid, index = array(item, 2)
        yield bytestring(txid, 32).hex(), uint(index, 0xFFFF)


def block_transactions(data):
    """(txid, inputs, output columns) of each transaction of a stored Shelley to Conway block."""
    _, block = array(data, 2)  # [era, [header, bodies, witnesses, auxiliary, ? invalid]]
    for body in items(array(block, 4, 5)[1], 4):
        found = fields(body)
        yield blake2b(body), list(input_keys(found[0])), [tx_out(output) for output in items(found[1], 4)]


# Address strings

# Each five-bit group selects the same combination of the five BIP-173 generators.
POLYMOD = (0,)
for generator in (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3):
    POLYMOD += tuple(previous ^ generator for previous in POLYMOD)


def polymod(values):
    check = 1
    for value_ in values:
        check = (check & 0x1FFFFFF) << 5 ^ value_ ^ POLYMOD[check >> 25]
    return check


def bech32(text):
    """Prefix and bytes of a bech32 string (BIP-173 without its length limit)."""
    prefix, _, tail = text.rpartition("1")
    values = [BECH32.find(c) for c in tail]
    if not prefix or not prefix.isascii() or len(values) < 6 or -1 in values:
        raise Bad(f"not bech32: {text}")
    expanded = [ord(c) >> 5 for c in prefix] + [0] + [ord(c) & 31 for c in prefix]
    if polymod(expanded + values) != 1:
        raise Bad(f"wrong bech32 checksum: {text}")
    out, bits, size = bytearray(), 0, 0
    for group in values[:-6]:
        bits, size = (bits << 5 | group) & 0xFFF, size + 5
        if size >= 8:
            size -= 8
            out.append(bits >> size & 0xFF)
    if size >= 5 or bits & ((1 << size) - 1):
        raise Bad(f"wrong bech32 padding: {text}")
    return prefix, bytes(out)


def base58(text):
    number = 0
    for c in text:
        digit = BASE58.find(c)
        if digit < 0:
            raise Bad(f"not base58: {text}")
        number = number * 58 + digit
    zeros = len(text) - len(text.lstrip("1"))
    return bytes(zeros) + number.to_bytes((number.bit_length() + 7) // 8, "big")


def address_bytes(text):
    """The ledger bytes of a bech32 Shelley payment address or a base58 Byron address."""
    if text.startswith(("addr1", "addr_test1")):
        prefix, raw = bech32(text)
        # Header byte: the address type (0-7 pay) and the network.
        if not raw or raw[0] >> 4 > 7 or {0: "addr_test", 1: "addr"}.get(raw[0] & 15) != prefix:
            raise Bad(f"not a payment address: {text}")
        return raw
    raw = base58(text)  # Byron: [#6.24(bytes .cbor [root, attributes, type]), crc32]
    wrapped, checksum = array(raw, 2)
    if binascii.crc32(bytestring(untag(wrapped, 24))) != uint(checksum):
        raise Bad(f"wrong Byron address checksum: {text}")
    return raw


# cardano-cli JSON

def unique_keys(pairs):
    found = dict(pairs)
    if len(found) != len(pairs):
        raise Bad("a JSON object repeats a key")
    return found


def object_of(item):
    if not isinstance(item, dict):
        raise Bad(f"expected a JSON object, not {item!r}")
    return item


def amount_of(item, least=0):
    # Aeson can write a large integer in scientific notation. Never pass
    # through binary floating point: the low digits are part of the value.
    if isinstance(item, Decimal) and item.is_finite() and item.as_tuple().exponent >= 0:
        if least <= item < 2**64:
            return int(item)
    if type(item) is not int or not least <= item < 2**64:
        raise Bad(f"{item!r} is not an amount")
    return item


def unhex(text, size=None):
    if not (isinstance(text, str) and re.fullmatch(r"(?:[0-9a-f]{2})*", text)
            and (size is None or len(text) == 2 * size)):
        raise Bad(f"{text!r} is not hex of the right length")
    return bytes.fromhex(text)

def json_datum(output):
    """The datum column of a JSON output. The CLI gives the hash of an inline datum."""
    hashed, inline = output.get("datumhash"), output.get("inlineDatumhash")
    if inline is None:
        if any(output.get(name) is not None
               for name in ("datum", "inlineDatum", "inlineDatumRaw")):
            raise Bad("a JSON datum without its hash")
        return "-" if hashed is None else "hash:" + unhex(hashed, 32).hex()
    digest = unhex(inline, 32).hex()
    raw = output.get("inlineDatumRaw")  # older releases omit it
    if hashed is not None or (raw is not None and blake2b(unhex(raw)) != digest):
        raise Bad("the JSON datum fields do not agree")
    return "inline:" + digest


def json_script(output, wrapped_plutus):
    """Return None only for native script trees without original bytes."""
    reference = output.get("referenceScript")
    if reference is None:
        return "-"
    script = object_of(object_of(reference).get("script"))
    kind = script.get("type")
    if kind in PLUTUS:
        program = unhex(script.get("cborHex"))
        # A Plutus program is itself encoded. Strip the old text envelope's
        # extra byte string only when the exporting dialect requires it.
        return script_column(PLUTUS[kind], bytestring(program) if wrapped_plutus else program)
    if kind == "SimpleScript":
        # cardano-cli 11 writes the native CBOR item, not a byte string.
        program = unhex(script.get("cborHex"))
        parts = array(program, 2, 3)
        if len(parts) != (3 if uint(parts[0], 5) == 3 else 2):
            raise Bad("wrong native script field count")
        return script_column(0, program)
    if kind in NATIVE:
        return None
    raise Bad(f"unknown reference script type {kind!r}")


def from_json(data, *, wrapped_plutus=False):
    """The rows of a `query utxo --output-json` answer; see [[json_script]] for None."""
    document = json.loads(data, parse_float=Decimal, object_pairs_hook=unique_keys)
    return ordered(list(json_rows(object_of(document).items(), wrapped_plutus)))


def json_rows(pairs, wrapped_plutus):
    for key, output in pairs:
        match = re.fullmatch(r"([0-9a-f]{64})#(0|[1-9][0-9]{0,4})", key)
        if not match or int(match[2]) > 0xFFFF:
            raise Bad(f"{key!r} is not txid#index")
        if unknown := object_of(output).keys() - JSON_KEYS:
            raise Bad(f"{key}: unknown keys {sorted(unknown)}")
        total = dict(object_of(output["value"]))
        coin = amount_of(total.pop("lovelace"))
        quantities = {}
        for policy, names in total.items():
            for name, quantity in object_of(names).items():
                asset = unhex(policy, 28), unhex(name)
                if len(asset[1]) > 32:
                    raise Bad(f"{key}: an asset name of {len(asset[1])} bytes")
                quantities[asset] = amount_of(quantity, 1)
        yield (match[1], int(match[2]), address_bytes(output["address"]).hex(), coin,
               assets_column(quantities), json_datum(output), json_script(output, wrapped_plutus))


def json_outputs(stream, chunk_size=1 << 18):
    """Iterate the outer object of a CLI answer. Let the JSON decoder parse each complete
    key and output, including escapes, nested objects, duplicate fields and exact decimals."""
    decoder = json.JSONDecoder(parse_float=Decimal, object_pairs_hook=unique_keys)
    whitespace = re.compile(r"[ \t\r\n]*")
    data, at = "", 0

    def more():
        nonlocal data, at
        part = stream.read(chunk_size)
        if not part:
            return False
        data, at = data[at:] + part, 0
        return True

    def peek():
        nonlocal at
        while True:
            at = whitespace.match(data, at).end()
            if at < len(data):
                return data[at]
            if not more():
                return ""

    def take(char):
        nonlocal at
        if peek() != char:
            raise Bad(f"expected {char!r} in the JSON output map")
        at += 1

    def item(start):
        nonlocal at
        if peek() != start:
            raise Bad(f"expected an item starting with {start!r} in the JSON output map")
        while True:
            try:
                value, at = decoder.raw_decode(data, at)
                return value
            except json.JSONDecodeError as error:
                if not more():
                    raise Bad(f"invalid JSON output: {error}") from error

    take("{")
    if peek() != "}":
        while True:
            key = item('"')
            take(":")
            yield key, item("{")
            if peek() == "}":
                break
            take(",")
    take("}")
    if peek():
        raise Bad("trailing data after the JSON output map")


def check_json(stream, rows, wrapped_plutus=False):
    """The CBOR rows are sorted. JSON may come in any order, including #10 before #2.
    Keep only a reference per matching output, and retain differences for the report."""
    shown, extra = [None] * len(rows), []
    for row in json_rows(json_outputs(stream), wrapped_plutus):
        key = row[:2]
        at = bisect.bisect_left(rows, key)
        if at == len(rows) or rows[at][:2] != key:
            extra.append(row)
            continue
        if shown[at] is not None:
            raise Bad(f"{key[0]}#{key[1]} appears twice")
        expected = rows[at]
        # Only a native reference script can lose its original bytes in the CLI JSON.
        if row[6] is None and expected[6].startswith("0:"):
            row = (*row[:6], expected[6])
        shown[at] = expected if row == expected else row
    if extra or shown != rows:
        actual = heapq.merge(filter(None, shown), ordered(extra), key=lambda row: row[:2])
        counts, _, first = compare(rows, actual)
        raise Bad(f"the CBOR (A) and JSON (B) answers differ: {counts}, first {first}")


# Canonical files

def row_line(row):
    return "\t".join(map(str, row))


def canonical(headers, rows):
    return "".join(canonical_lines(headers, rows))


def canonical_lines(headers, rows):
    yield HEADER + "\n"
    for key, text in headers.items():
        yield f"# {key} {text}\n"
    for row in rows:
        yield row_line(row) + "\n"


def assets_ordered(column):
    if column == "-":
        return True
    parts = [asset.split("=") for asset in column.split(",")]
    names = [asset.split(".") for asset, _ in parts]
    return (all(first < second for first, second in zip(names, names[1:]))
            and all(int(quantity) < 2**64 for _, quantity in parts))


def read_canonical(stream):
    """Read the headers now and validate the rows as the caller consumes them."""
    framing = f"a canonical file starts with {HEADER!r} and ends with LF"
    if stream.readline() != (HEADER + "\n").encode():
        raise Bad(framing)
    headers = {}
    lines = enumerate(stream, 2)
    for number, raw in lines:
        if not raw.startswith(b"# "):
            return headers, parse_rows(itertools.chain(((number, raw),), lines))
        if not raw.endswith(b"\n"):
            raise Bad(framing)
        key, _, text = raw[2:-1].decode().partition(" ")
        if key in headers:
            raise Bad(f"line {number}: header {key} appears twice")
        headers[key] = text
    return headers, iter(())


def parse_rows(lines):
    previous = None
    for number, raw in lines:
        if not raw.endswith(b"\n"):
            raise Bad(f"line {number}: a canonical file ends with LF")
        line = raw[:-1].decode()
        match = ROW.fullmatch(line)
        if not match:
            raise Bad(f"line {number}: not a canonical row")
        row = (match[1], int(match[2]), match[3], int(match[4]), match[5], match[6], match[7])
        if row[1] > 0xFFFF or row[3] >= 2**64 or not assets_ordered(row[4]):
            raise Bad(f"line {number}: a number or the asset order is wrong")
        if previous is not None and previous >= row[:2]:
            raise Bad(f"line {number}: rows are out of order or repeated")
        previous = row[:2]
        yield row


def read_input(stream, *, wrapped_plutus=False):
    """(headers, rows) of a canonical file, or of a cardano-cli CBOR, CBOR hex or JSON file."""
    if stream.peek(1).startswith(b"#"):
        return read_canonical(stream)
    data = stream.read()
    if data.lstrip().startswith(b"{"):
        rows = from_json(data, wrapped_plutus=wrapped_plutus)
        if lost := next((row for row in rows if None in row), None):
            raise Bad(f"{lost[0]}#{lost[1]}: the JSON does not keep the bytes of a native "
                      "script; use CBOR output")
        return {}, rows
    if data and data[0] >> 5 != 5:  # not a CBOR map, so CBOR as hex text
        data = binascii.unhexlify(data.strip())
    return {}, from_cbor(data)


# Projections, comparison and controls

class Summary:
    """A projection that needs the distinct asset names, not every unspent output."""

    def __init__(self):
        self.digest = hashlib.blake2b(digest_size=32)
        self.policies, self.assets, self.kinds = set(), set(), collections.Counter()
        self.count = self.coin = 0

    def add(self, row):
        self.digest.update(f"{row_line(row)}\n".encode())
        self.count += 1
        self.coin += row[3]
        self.kinds["byron"] += row[2].startswith("82")
        if row[4] != "-":
            self.kinds["with assets"] += 1
            for asset in row[4].split(","):
                name = asset.partition("=")[0]
                self.assets.add(name)
                self.policies.add(name[:56])
        self.kinds["datum", row[5].partition(":")[0]] += 1
        self.kinds["script", row[6].partition(":")[0]] += 1

    def observe(self, rows):
        for row in rows:
            self.add(row)
            yield row

    def lines(self):
        kinds = self.kinds
        scripts = ", ".join(f"{name} {kinds['script', str(language)]}"
                            for language, name in enumerate(("native", "V1", "V2", "V3")))
        return [f"rows {self.count} (Byron addresses {kinds['byron']})",
                f"lovelace {self.coin}",
                f"assets {len(self.assets)} of {len(self.policies)} policies on {kinds['with assets']} outputs",
                f"datum hashes {kinds['datum', 'hash']}, inline datums {kinds['datum', 'inline']}",
                f"reference scripts {scripts}",
                f"digest {self.digest.hexdigest()}"]


def summary(rows):
    totals = Summary()
    for row in rows:
        totals.add(row)
    return totals.lines()


def compare(a, b):
    """Merge two ordered streams. Read both to the end, even after a difference."""
    counts = dict.fromkeys(("same", "different", "only in A", "only in B"), 0)
    columns, first = collections.Counter(), None
    a, b = iter(a), iter(b)
    left, right = next(a, None), next(b, None)
    while left is not None or right is not None:
        x, y = left, right
        if x and y and x[:2] == y[:2]:
            kind = "same" if x == y else "different"
            if kind == "different":
                columns.update(name for name, p, q in zip(COLUMNS, x, y) if p != q)
        elif y is None or (x is not None and x[:2] < y[:2]):
            kind, y = "only in A", None
        else:
            kind, x = "only in B", None
        if x is not None:
            left = next(a, None)
        if y is not None:
            right = next(b, None)
        counts[kind] += 1
        if kind != "same" and first is None:
            first = x, y
    return counts, columns, first


def terminal_control(unspent, directory, tip_slot, tip_hash):
    """When the old known outputs are all spent, walk back from the actual
    immutable tip. Check the signed commitments before using a recent output."""
    expected = tip_hash
    consumed = set()
    for index in sorted(Path(directory).glob("*.secondary"), reverse=True):
        table = index.read_bytes()
        if len(table) % SECONDARY.size:
            raise Bad("partial secondary index")
        with index.with_suffix(".chunk").open("rb") as chunk:
            end = chunk.seek(0, os.SEEK_END)
            for pos in range(len(table) - SECONDARY.size, -1, -SECONDARY.size):
                start, offset, size, crc, digest, slot = SECONDARY.unpack_from(table, pos)
                if digest.hex() != expected or slot > tip_slot or not 0 <= start < end:
                    raise Bad("secondary index does not follow the reference tip")
                chunk.seek(start)
                data = chunk.read(end - start)
                end = start
                if binascii.crc32(data) != crc or blake2b(data[offset:offset + size]) != expected:
                    raise Bad("the immutable block does not match its index")
                kind, block = array(data, 2)
                parts = array(block, 4, 5)
                header = items(array(parts[0], 2)[0], 4)
                proof = b"".join(hashlib.blake2b(p, digest_size=32).digest() for p in parts[1:])
                if (uint(header[1]) != slot or blake2b(parts[0]) != expected or
                        blake2b(proof) != bytestring(header[8 if uint(kind) <= 5 else 7], 32).hex()):
                    raise Bad("the body does not match its header")
                failed = {uint(i) for i in items(parts[4], 4)} if len(parts) == 5 else set()
                bodies = items(parts[1], 4)
                for i in reversed(range(len(bodies))):
                    body = fields(bodies[i])
                    outputs = items(body[1], 4)
                    if i in failed:
                        spent = input_keys(body[13])
                        made = [(len(outputs), body[16])] if 16 in body else []
                    else:
                        spent = input_keys(body[0])
                        made = enumerate(outputs)
                    consumed.update(spent)
                    txid = blake2b(bodies[i])
                    checked = 0
                    for n, output in made:
                        key = txid, n
                        if key in consumed:
                            continue
                        if key not in unspent or unspent[key][2:] != tx_out(output):
                            raise Bad(f"recent output differs: {txid}#{n}")
                        checked += 1
                    if checked:
                        if any(key in unspent for key in consumed):
                            raise Bad("an input of the final transactions is unspent")
                        return checked, slot
                expected = bytestring(header[2], 32).hex()
    raise Bad("the tip has no transaction output to check")


def controls(rows, network, tip_slot, genesis, fixtures=FIXTURES, *, archive=None, tip_hash=None):
    """Check outputs whose fate follows from public data; returns the report lines."""
    unspent = {row[:2]: row for row in rows}
    balances = json.loads(Path(genesis).read_bytes())
    if balances["avvmDistr"]:
        raise Bad("the genesis control does not cover avvmDistr")
    matched = 0
    for key, amount in balances["nonAvvmBalances"].items():
        address = address_bytes(key)
        if row := unspent.get((blake2b(address), 0)):
            if row[2:] != (address.hex(), int(amount), "-", "-", "-"):
                raise Bad(f"genesis output differs: {row_line(row)}")
            matched += 1
    report = [f"control genesis: unspent and equal {matched} of "
              f"{len(balances['nonAvvmBalances'])} Byron balances"]

    for facts_file in sorted(Path(fixtures).glob(f"{network}-*.json")):
        facts = json.loads(facts_file.read_bytes())
        name, slot = facts_file.stem, facts["slot"]
        transactions = list(block_transactions(facts_file.with_suffix(".cbor").read_bytes()))
        if [txid for txid, _, _ in transactions] != facts["tx_ids"] or facts["invalid_txs"]:
            raise Bad(f"{name}: the block does not match its facts, or has failed transactions")
        created = {(txid, index): columns for txid, _, outputs in transactions
                   for index, columns in enumerate(outputs)}
        if slot > tip_slot:
            if created.keys() & unspent.keys():
                raise Bad(f"{name}: an output of a block after the tip is unspent")
            report.append(f"control {name}: after the tip; absent outputs {len(created)}")
            continue
        consumed = [spent for _, inputs, _ in transactions for spent in inputs]
        if wrong := [spent for spent in consumed if spent in unspent]:
            raise Bad(f"{name}: consumed inputs are unspent: {wrong}")
        found = 0
        for key, columns in created.items():
            if row := unspent.get(key):
                if row[2:] != columns:
                    raise Bad(f"{name}: output differs: {row_line(row)}")
                found += 1
        if spent_at := facts.get("first_tx_spent_in_slot"):
            # A later block spends at least one output of the first transaction.
            first = [key for key in created if key[0] == transactions[0][0]]
            left = sum(key in unspent for key in first)
            if left == len(first) if tip_slot >= spent_at else len(first) == 1 and not left:
                raise Bad(f"{name}: {left} of {len(first)} outputs of the first transaction are "
                          f"unspent, but a block at slot {spent_at} spends it")
        matched += found
        report.append(f"control {name}: unspent and equal {found} of {len(created)} outputs; "
                      f"consumed inputs {len(consumed)}")
    if not matched and archive and tip_hash:
        matched, slot = terminal_control(unspent, archive, tip_slot, tip_hash)
        report.append(f"control at slot {slot}: unspent and equal {matched} recent outputs")
    if not matched:
        raise Bad("no known output is in the set: wrong network or wrong decoding")
    return report


# The node of the lab

def add_node_arguments(command):
    command.add_argument("--cli", help="cardano-cli (default: $REFERENCE_CLI)")
    command.add_argument("--socket", help="node socket (default: $REFERENCE_SOCKET)")
    command.add_argument("--magic", type=int, help="network magic (default: $REFERENCE_MAGIC)")
    command.add_argument("--timeout", type=float, default=600, help="seconds per query")


def node_query(args):
    """query(*what): the output of `cardano-cli query what...` on the node of the lab, or of
    --cli, --socket and --magic."""
    cli = args.cli or os.environ.get("REFERENCE_CLI")
    socket = args.socket or os.environ.get("REFERENCE_SOCKET")
    magic = args.magic or os.environ.get("REFERENCE_MAGIC")
    if not (cli and socket and magic):
        raise Bad("run inside tools/reference/reference.py, or give --cli, --socket and --magic")
    # Both Vector networks and Prime mainnet use the magic of Cardano mainnet with network id
    # Mainnet, which --mainnet states; cardano-cli 11 refuses --testnet-magic for them.
    flags = (["--mainnet"] if str(magic) == "764824073" else ["--testnet-magic", str(magic)])

    def query(*what):
        result = subprocess.run([cli, "query", *what, *flags, "--socket-path", socket],
                                capture_output=True, timeout=args.timeout)
        if result.returncode:
            error = result.stderr.decode(errors="replace").strip()
            raise Bad(f"cardano-cli query {what[0]} failed: {error}")
        return result.stdout

    return query


def lab_tip(query):
    """The tip of the node, which must be the point of the lab."""
    tip = json.loads(query("tip"))
    if os.environ.get("REFERENCE_TIP_HASH") not in (None, tip["hash"]):
        raise Bad(f"the node tip {tip['hash']} is not the point of the lab")
    return tip


# Commands

def dump_command(args):
    network, config = os.environ.get("REFERENCE_PROFILE"), os.environ.get("REFERENCE_CONFIG")
    if not args.no_controls and not (network and config):
        raise Bad("the controls need the environment of the lab; use --no-controls")
    query = node_query(args)
    tip = lab_tip(query)
    with tempfile.TemporaryDirectory(prefix="utxo.") as scratch:
        document, binary = Path(scratch, "answer.json"), Path(scratch, "answer.cbor")
        query("utxo", "--whole-utxo", "--output-json", "--out-file", str(document))
        # The CLI that writes the text envelope, not the node behind its socket,
        # determines both the CBOR output option and the JSON representation.
        cli = args.cli or os.environ["REFERENCE_CLI"]
        version = subprocess.check_output([cli, "--version"], timeout=args.timeout, text=True).split()[1]
        if version.startswith("10.1."):
            import n2c
            socket = args.socket or os.environ["REFERENCE_SOCKET"]
            magic = int(args.magic or os.environ["REFERENCE_MAGIC"])
            with n2c.Client(socket, magic, args.timeout, version=18) as node:
                rows = from_cbor(node.current_cbor(tip["era"], [7]))  # GetUTxOWhole
        elif version.startswith("10.8."):
            query("utxo", "--whole-utxo", "--output-cbor", "--out-file", str(binary))
            rows = from_cbor(binascii.unhexlify(binary.read_bytes().strip()))
        else:
            query("utxo", "--whole-utxo", "--output-cbor-bin", "--out-file", str(binary))
            rows = from_cbor(binary.read_bytes())
        with document.open(encoding="utf-8") as stream:
            check_json(stream, rows, wrapped_plutus=version.startswith("10.1."))
    if lab_tip(query)["hash"] != tip["hash"]:
        raise Bad("the tip moved during the queries")

    headers = {"network": network} if network else {}
    headers |= {"point": f"{tip['slot']} {tip['hash']}", "era": tip["era"]}
    with args.out.open("w", encoding="utf-8") as stream:
        stream.writelines(canonical_lines(headers, rows))
    print(f"point slot {tip['slot']} {tip['hash']} block {tip['block']} ({tip['era']})")
    print("\n".join(summary(rows)))
    if not args.no_controls:
        genesis = Path(config).parent / "genesis/byron/genesis.json"
        print("\n".join(controls(rows, network, tip["slot"], genesis,
                                 archive=os.environ.get("REFERENCE_IMMUTABLE"), tip_hash=tip["hash"])))
    return 0


def normalize_command(args):
    with open(args.input, "rb") as stream:
        text = canonical(*read_input(stream, wrapped_plutus=args.wrapped_plutus))
    if args.out:
        args.out.write_text(text)
    else:
        sys.stdout.write(text)
    return 0


def summary_command(args):
    with open(args.input, "rb") as stream:
        print("\n".join(summary(read_input(stream)[1])))
    return 0


def compare_command(args):
    left, right = Summary(), Summary()
    with open(args.a, "rb") as a, open(args.b, "rb") as b:
        headers_a, rows_a = read_input(a)
        headers_b, rows_b = read_input(b)
        for key in ("network", "point"):
            x, y = headers_a.get(key), headers_b.get(key)
            if x and y and x != y and not args.any_point:
                raise Bad(f"different {key}: A {x}, B {y} (--any-point compares anyway)")
        del headers_a, headers_b  # a Marrow header can include the entire epoch report
        counts, columns, first = compare(left.observe(rows_a), right.observe(rows_b))
    for side, totals in (("A", left), ("B", right)):
        print("\n".join(f"{side} {line}" for line in totals.lines()))
    print(", ".join(f"{kind} {count}" for kind, count in counts.items()))
    if first is None:
        return 0
    if columns:
        print("different columns: "
              + ", ".join(f"{name} {count}" for name, count in columns.items()))
    x, y = first
    row = x or y
    if x and y:
        why = ", ".join(name for name, p, q in zip(COLUMNS, x, y) if p != q)
    else:
        why = "only in A" if x else "only in B"
    print(f"first difference {row[0]}#{row[1]}: {why}")
    for side, found in (("A", x), ("B", y)):
        print(f"  {side} {row_line(found) if found else '(no output)'}")
    return 1


def main(argv=None):
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(required=True, metavar="COMMAND")

    command = commands.add_parser("dump", help="query the reference node and check its answer")
    command.add_argument("--out", type=Path, required=True, help="the canonical file to write")
    add_node_arguments(command)
    command.add_argument("--no-controls", action="store_true",
                         help="skip the genesis and block controls")
    command.set_defaults(run=dump_command)

    command = commands.add_parser("normalize", help="write the canonical form of an answer")
    command.add_argument("input")
    command.add_argument("--out", type=Path)
    command.add_argument("--wrapped-plutus", action="store_true",
                         help="cardano-cli 10.1 JSON with wrapped Plutus reference scripts")
    command.set_defaults(run=normalize_command)

    command = commands.add_parser("summary", help="print the compact projection")
    command.add_argument("input")
    command.set_defaults(run=summary_command)

    command = commands.add_parser("compare", help="count differences, show the first one")
    command.add_argument("a")
    command.add_argument("b")
    command.add_argument("--any-point", action="store_true",
                         help="compare files of different points")
    command.set_defaults(run=compare_command)

    args = parser.parse_args(argv)
    try:
        return args.run(args)
    except (Bad, OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        print(f"utxo: {type(error).__name__}: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
