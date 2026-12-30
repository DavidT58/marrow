"""Probe inputs from the reference's own chain prefix and genesis files.

Nothing here is hard-coded, and the check never prints the values.
"""
import binascii
from collections import deque
import hashlib
from itertools import islice
import json

import minicbor
import reference
import utxo

B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
B32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def blake256(data):
    return hashlib.blake2b(data, digest_size=32).digest()


def bech32(prefix, data):
    bits, value, words = 0, 0, []
    for byte in data:
        value = value << 8 | byte
        bits += 8
        while bits >= 5:
            bits -= 5
            words.append(value >> bits & 31)
    if bits:
        words.append(value << (5 - bits) & 31)

    def polymod(values):
        check = 1
        for item in values:
            top = check >> 25
            check = (check & 0x1ffffff) << 5 ^ item
            for bit, generator in enumerate((0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd,
                                             0x2a1462b3)):
                if top >> bit & 1:
                    check ^= generator
        return check

    expanded = [ord(c) >> 5 for c in prefix] + [0] + [ord(c) & 31 for c in prefix]
    checksum = polymod(expanded + words + [0] * 6) ^ 1
    words += [checksum >> 5 * (5 - i) & 31 for i in range(6)]
    return prefix + "1" + "".join(B32[word] for word in words)


def base58(data):
    number, out = int.from_bytes(data, "big"), ""
    while number:
        number, digit = divmod(number, 58)
        out = B58[digit] + out
    return "1" * (len(data) - len(data.lstrip(b"\0"))) + out


def base58_decode(text):
    number = 0
    for char in text:
        number = number * 58 + B58.index(char)
    data = number.to_bytes((number.bit_length() + 7) // 8, "big")
    return b"\0" * (len(text) - len(text.lstrip("1"))) + data


def address_text(address):
    """The text form of a Byron (CBOR) or Shelley address."""
    if address[0] >> 4 == 8:
        return base58(address)
    mainnet = address[0] & 15 == 1
    if address[0] >> 4 >= 14:
        return bech32("stake" if mainnet else "stake_test", address)
    return bech32("addr" if mainnet else "addr_test", address)


def removed_in_conway(data, fields):
    """Ogmios cannot translate PPUP, genesis delegation or MIR to a Conway tip."""
    if 6 in fields:
        return True
    if 4 not in fields:
        return False
    start = fields[4][0]
    if data[start] >> 5 == 6:
        start = minicbor.head(data, start)[2]
    return any(minicbor.value(data, minicbor.head(data, at)[2]) in (5, 6)
               for at, _ in minicbor.items(data, start))


class Inputs:
    def __init__(self, profile, tip_era):
        self.conway = tip_era.lower() == "conway"
        self.network = 1 if profile["network_id"] == "Mainnet" else 0
        self.points = []  # the first two and last six points used by the cursor probes
        self.unspent = {}  # (transaction id, index) -> address bytes
        self.transaction = None  # newest Shelley-based transaction readable at the tip
        self.newest = None  # the id of the newest transaction of any era
        self.stakes = []  # (header nibble 0xe0 key or 0xf0 script, 28-byte hash)
        self.needed = {0xe0: 3, 0xf0: 2}
        self.pools = []  # 28-byte pool ids

    def add_stake(self, kind, digest):
        if self.needed[kind] and (kind, digest) not in self.stakes:
            self.needed[kind] -= 1
            self.stakes.append((kind, digest))

    def genesis(self, config_dir, files):
        byron = json.loads((config_dir / files["byron"]["path"]).read_bytes())
        for text in byron.get("nonAvvmBalances", {}):
            address = base58_decode(text)
            self.unspent[blake256(address), 0] = address
        shelley = json.loads((config_dir / files["shelley"]["path"]).read_bytes())
        for text in shelley.get("initialFunds", {}):
            address = bytes.fromhex(text)
            self.unspent[blake256(address), 0] = address
        staking = shelley.get("staking", {})
        self.pools += [bytes.fromhex(pool) for pool in staking.get("pools", {})]
        for credential in staking.get("stake", {}):
            self.add_stake(0xe0, bytes.fromhex(credential))

    def outref(self, data, span):
        transaction, index = minicbor.value(data, span[0])
        return transaction, index

    def byron_block(self, data, block):
        body = minicbor.items(data, block[0])[1]
        payload = minicbor.items(data, body[0])[0]
        for pair in minicbor.items(data, payload[0]):
            start, end = minicbor.items(data, pair[0])[0]
            identifier = blake256(data[start:end])
            inputs, outputs, _ = minicbor.items(data, start)
            for span in minicbor.items(data, inputs[0]):
                wrapped = minicbor.value(data, minicbor.items(data, span[0])[1][0])
                self.unspent.pop(tuple(minicbor.value(wrapped)), None)
            for index, output in enumerate(minicbor.items(data, outputs[0])):
                first = minicbor.items(data, output[0])[0]
                self.unspent[identifier, index] = bytes(data[first[0]:first[1]])
            self.newest = identifier

    def shelley_block(self, data, era, block):
        parts = minicbor.items(data, block[0])
        bodies = minicbor.items(data, parts[1][0])
        if not bodies:
            return
        witnesses = minicbor.items(data, parts[2][0])
        metadata = minicbor.items(data, parts[3][0])
        auxiliary = {minicbor.value(data, key[0]): item for key, item in
                     zip(metadata[::2], metadata[1::2])}
        invalid = set(minicbor.value(data, parts[4][0])) if len(parts) > 4 else set()
        for number, ((start, end), witness) in enumerate(zip(bodies, witnesses)):
            body = minicbor.items(data, start)
            fields = {minicbor.value(data, key[0]): item for key, item in
                      zip(body[::2], body[1::2])}
            spend = fields.get(13 if number in invalid else 0)
            if spend:
                at = spend[0]
                if data[at] >> 5 == 6:  # the set tag 258
                    at = minicbor.head(data, at)[2]
                for span in minicbor.items(data, at):
                    self.unspent.pop(self.outref(data, span), None)
            identifier = blake256(data[start:end])
            self.newest = identifier
            if not self.conway or not removed_in_conway(data, fields):
                item = auxiliary.get(number)
                aux = bytes(data[item[0]:item[1]]) if item else b"\xf6"
                witness_bytes = bytes(data[witness[0]:witness[1]])
                if era >= 5:
                    flag = b"\xf4" if number in invalid else b"\xf5"
                    cbor = b"\x84" + bytes(data[start:end]) + witness_bytes + flag + aux
                else:
                    cbor = b"\x83" + bytes(data[start:end]) + witness_bytes + aux
                self.transaction = identifier, cbor
            outputs = minicbor.items(data, fields[1][0]) if 1 in fields else []
            # An invalid transaction consumes the collateral only. Its return
            # output, if present, follows the omitted ordinary output indices.
            if number in invalid:
                created = [(len(outputs), fields[16])] if 16 in fields else []
            else:
                created = enumerate(outputs)
            for index, (at, _) in created:
                output = minicbor.value(data, at)
                address = output[0]  # an array, or from Babbage a map with key 0
                self.unspent[identifier, index] = address
                if address[0] >> 4 <= 3:  # a base address with a stake credential
                    self.add_stake(0xf0 if address[0] & 0x20 else 0xe0, address[29:57])

    def spent_redeemers(self):
        """Spending pointers that name consumed inputs of the selected transaction.

        On a collateral-only transaction the ledger did not consume the spending inputs.
        Redeemer indices refer to the ascending input set, not its order on the wire.
        """
        if not self.transaction:
            return set()
        raw = self.transaction[1]
        parts = minicbor.items(raw, 0)
        if len(parts) != 4 or minicbor.value(raw, parts[2][0]) is not True:
            return set()

        def field(at, key):
            fields = minicbor.items(raw, at)
            return next((v[0] for k, v in zip(fields[::2], fields[1::2])
                         if minicbor.value(raw, k[0]) == key), None)

        at = field(parts[1][0], 5)
        if at is None:
            return set()
        entries = minicbor.items(raw, at)
        if raw[at] >> 5 == 5:  # Conway map: keys are [purpose, index]
            entries = entries[::2]
        inputs = sorted(set(map(tuple, minicbor.value(raw, field(parts[0][0], 0)))))
        spent = set()
        for start, _ in entries:
            purpose, index = minicbor.items(raw, start)[:2]
            if minicbor.value(raw, purpose[0]) == 0:
                i = minicbor.value(raw, index[0])
                if i < len(inputs) and inputs[i] not in self.unspent:
                    spent.add(i)
        return spent

    def unspent_outputs(self, limit):
        """Unspent outputs, newest first: (transaction id, index, address)."""
        return [(tx, index, self.unspent[tx, index])
                for tx, index in islice(reversed(self.unspent), limit)]

    def address(self, kind, digest):
        return bytes([kind | self.network]) + digest


def indexed_blocks(immutable, chunk):
    """Give the point, block and first body field. Bind the fast skip to the header hash."""
    table = (immutable / f"{chunk:05}.secondary").read_bytes()
    if len(table) % utxo.SECONDARY.size:
        raise reference.Failure(f"chunk {chunk}: partial secondary entry")
    entries = list(utxo.SECONDARY.iter_unpack(table))
    raw = memoryview((immutable / f"{chunk:05}.chunk").read_bytes())
    if (entries and entries[0][0]) or (not entries and raw):
        raise reference.Failure(f"chunk {chunk}: unindexed first block")
    for i, (start, offset, size, crc, digest, marker) in enumerate(entries):
        end = entries[i + 1][0] if i + 1 < len(entries) else len(raw)
        block = raw[start:end]
        after = offset + size
        if (end > len(raw) or offset != 3 or not size or after >= len(block)
                or block[0] != 0x82 or block[1] >= 24 or block[2] >> 5 != 4
                or binascii.crc32(block) != crc):
            raise reference.Failure(f"chunk {chunk}, block {i}: invalid block or indexed header span")
        header = hashlib.blake2b(digest_size=32)
        if block[1] <= 1:  # the Byron header hash also covers [kind, ...]
            header.update(block[:2])
        header.update(block[offset:after])
        if header.digest() != digest:
            raise reference.Failure(f"chunk {chunk}, block {i}: wrong indexed header")
        yield (reference.block_slot(chunk, i, marker), digest), block, after


def read(immutable, chunks, profile, config_dir, tip_era, observe=None):
    """Collect probe inputs. Optionally visit each header on the same ordered pass."""
    inputs = Inputs(profile, tip_era)
    recent = deque(maxlen=6)
    inputs.genesis(config_dir, profile["genesis"])
    for chunk in range(chunks):
        for point, data, after in indexed_blocks(immutable, chunk):
            if observe is not None:
                observe(point[0], data)
            if len(inputs.points) < 2:
                inputs.points.append(point)
            else:
                recent.append(point)
            # Most Apex blocks have no transactions. Do not traverse the entire header
            # and body to discover an empty list. Keep every point, including EBBs.
            era = data[1]
            if era == 0:
                continue
            payload = minicbor.head(data, after)[2] if era == 1 else after
            if data[payload] == 0x80 or data[payload] == 0x9f and data[payload + 1] == 0xff:
                continue
            block = (2, len(data))
            if era == 1:
                inputs.byron_block(data, block)
            else:
                inputs.shelley_block(data, era, block)
    inputs.points.extend(recent)
    return inputs
