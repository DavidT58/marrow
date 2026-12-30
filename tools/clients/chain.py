"""Probe inputs from the reference's own chain prefix and genesis files.

Nothing here is hard-coded, and the check never prints the values.
"""
import hashlib
import json

import minicbor
import reference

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


class Inputs:
    def __init__(self, profile):
        self.network = 1 if profile["network_id"] == "Mainnet" else 0
        self.points = []  # (slot, header hash) of every block of the prefix
        self.unspent = {}  # (transaction id, index) -> address bytes
        self.spent = set()
        self.transaction = None  # (id, CBOR) of the newest Shelley-based transaction
        self.newest = None  # the id of the newest transaction of any era
        self.stakes = []  # (header nibble 0xe0 key or 0xf0 script, 28-byte hash)
        self.pools = []  # 28-byte pool ids

    def add_stake(self, kind, digest):
        if (kind, digest) not in self.stakes:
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
                self.spent.add(tuple(minicbor.value(wrapped)))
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
                self.spent.update(self.outref(data, span) for span in minicbor.items(data, at))
            identifier = blake256(data[start:end])
            self.newest = identifier
            item = auxiliary.get(number)
            aux = bytes(data[item[0]:item[1]]) if item else b"\xf6"
            witness_bytes = bytes(data[witness[0]:witness[1]])
            if era >= 5:  # Alonzo on: the validity flag is part of the transaction
                flag = b"\xf4" if number in invalid else b"\xf5"
                cbor = b"\x84" + bytes(data[start:end]) + witness_bytes + flag + aux
            else:
                cbor = b"\x83" + bytes(data[start:end]) + witness_bytes + aux
            self.transaction = identifier, cbor
            if number in invalid:
                continue
            outputs = fields.get(1)
            for index, (at, _) in enumerate(minicbor.items(data, outputs[0]) if outputs else ()):
                output = minicbor.value(data, at)
                address = output[0]  # an array, or from Babbage a map with key 0
                self.unspent[identifier, index] = address
                if address[0] >> 4 <= 3:  # a base address with a stake credential
                    self.add_stake(0xf0 if address[0] & 0x20 else 0xe0, address[29:57])

    def unspent_outputs(self, limit):
        """Unspent outputs, newest first: (transaction id, index, address)."""
        found = [(transaction, index, address) for (transaction, index), address in
                 self.unspent.items() if (transaction, index) not in self.spent]
        return found[::-1][:limit]

    def address(self, kind, digest):
        return bytes([kind | self.network]) + digest


def read(immutable, chunks, profile, config_dir):
    inputs = Inputs(profile)
    inputs.genesis(config_dir, profile["genesis"])
    for chunk in range(chunks):
        for point, data in reference.chunk_blocks(immutable, chunk):
            inputs.points.append(point)
            tag, block = minicbor.items(data, 0)
            era = minicbor.value(data, tag[0])
            if era == 1:
                inputs.byron_block(data, block)
            elif era > 1:
                inputs.shelley_block(data, era, block)
    return inputs
