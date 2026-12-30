#!/usr/bin/env python3
"""Rebuild vectors.json, the address samples of pkg/address. Every expected reading, ledger byte
string and text form is derived here, independently of pkg/address.

    python3 fixtures/address/make.py

It fetches the pinned public sources: the CIP-19 test vectors, the golden addresses of
cardano-ledger and the Byron test blocks of pallas. The samples of the public Vector chains are
recorded in CHAIN with the network, chunk and slot of their first appearance.
"""
import binascii
import hashlib
import json
import re
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
OUT = HERE / "vectors.json"

# CC-BY-4.0
CIP19 = "https://raw.githubusercontent.com/cardano-foundation/CIPs/f5edbd86a704225b7782cf172bec9e90e385dd11/CIP-0019/README.md"
# Apache-2.0
LEDGER = "https://raw.githubusercontent.com/IntersectMBO/cardano-ledger/8af7a3a915a28ddfb091948dadc90b5609376a07/"
SHELLEY_GOLDEN = "eras/shelley/test-suite/test/Test/Cardano/Ledger/Shelley/Serialisation/Golden/Address.hs"
BYRON_GOLDEN = "eras/byron/ledger/impl/golden/cbor/common/"
ADDRESS_SPEC = "libs/cardano-ledger-core/test/Test/Cardano/Ledger/AddressSpec.hs"
# Apache-2.0: real blocks of Cardano mainnet (2, 3, 5, 6), the public testnet (7) and preprod (8).
PALLAS = "https://raw.githubusercontent.com/txpipe/pallas/ea497d5657eb4753fd2d5dda6517cf76306a47c5/test_data/"
PALLAS_BLOCKS = ["byron2", "byron3", "byron5", "byron6", "byron7", "byron8"]

# (name, network, chunk, slot, block kind, bytes) from a sample of the public Vector chains.
CHAIN = [
    ("vector-testnet-shelley-base", "testnet", 2, 43352, 2,
     "016b0c4f7b185897743e7947d3ad4b0beeae2b7a09bda52c52c5b9a50928214a645e04f32e296f00966715178d36404fa0ea673baba917f201"),
    ("vector-testnet-reward-key", "testnet", 17, 387516, 5,
     "e15b2771d79dcd758ee992e5b463dc7a1eaf01484a692b51889255017a"),
    ("vector-testnet-enterprise-key", "testnet", 84, 1833303, 6,
     "61d9dea5b3a9a539cec2b486ab68f11a7a476ddc0097472ba65ea5cdf9"),
    ("vector-testnet-enterprise-script", "testnet", 84, 1833535, 6,
     "7155154264a9ec0e3a3384679191d57617be8912fdfa5712f169931f8c"),
    ("vector-testnet-script-script", "testnet", 426, 9201974, 6,
     "310243b427016191f40e81e7894ff576d7858c1cd06f89f716cd31ce894e529b078988d4732626e301e68810c2487ea1dc08607f506e3ccc31"),
    ("vector-testnet-script-key", "testnet", 552, 11942689, 6,
     "11a6b9e7d72d5b39d11d7211dc4706f480855d731819bbc9b522006f384aee89758c07ed706429631ac4d6e59e617d59f522d9aa6ee50c54d0"),
    ("vector-mainnet-reward-script", "mainnet", 1770, 38234075, 7,
     "f1f6b094a89b58d5e196a53d6e5ebedcbb837db4a1b16a1477cf98305d"),
    ("vector-mainnet-enterprise-script", "mainnet", 834, 18025967, 7,
     "71944e154d587cf03e0b830f6dcc6c51ebfb9e3af85ff2c746d2203422"),
]

BECH32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def fetch(url):
    with urllib.request.urlopen(url) as reply:
        return reply.read()


def polymod(values):
    check = 1
    for value in values:
        top = check >> 25
        check = (check & 0x1FFFFFF) << 5 ^ value
        for i, generator in enumerate([0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]):
            if top >> i & 1:
                check ^= generator
    return check


def expanded(prefix):
    return [ord(c) >> 5 for c in prefix] + [0] + [ord(c) & 31 for c in prefix]


def fives(data):
    """The bytes in groups of five bits, the last one padded with zeros."""
    bits = "".join(f"{byte:08b}" for byte in data)
    bits += "0" * (-len(bits) % 5)
    return [int(bits[i:i + 5], 2) for i in range(0, len(bits), 5)]


def bech32_values(prefix, values, constant=1):
    check = polymod(expanded(prefix) + values + [0] * 6) ^ constant
    checksum = [check >> 5 * (5 - i) & 31 for i in range(6)]
    return prefix + "1" + "".join(BECH32[v] for v in values + checksum)


def bech32(prefix, data):
    return bech32_values(prefix, fives(data))


def bech32_bytes(text):
    prefix, _, rest = text.rpartition("1")
    values = [BECH32.index(c) for c in rest]
    assert polymod(expanded(prefix) + values) == 1, text
    bits = "".join(f"{v:05b}" for v in values[:-6])
    return prefix, bytes(int(bits[i:i + 8], 2) for i in range(0, len(bits) - 7, 8))


def base58(data):
    number, out = int.from_bytes(data, "big"), ""
    while number:
        number, digit = divmod(number, 58)
        out = BASE58[digit] + out
    return "1" * (len(data) - len(data.lstrip(b"\0"))) + out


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
    major, value, at = head(b, at)
    if major in (2, 3):
        return at + value
    if major == 6:
        return skip(b, at)
    if major in (4, 5):
        count = None if value is None else value * (2 if major == 5 else 1)
        while (b[at] != 0xFF) if count is None else count:
            at = skip(b, at)
            count = None if count is None else count - 1
        return at + (value is None)
    return at


def items(b, at):
    """The spans of the elements of the array or map at `at`; a map alternates keys and values."""
    major, count, at = head(b, at)
    assert major in (4, 5)
    if count is not None and major == 5:
        count *= 2
    spans = []
    while (b[at] != 0xFF) if count is None else len(spans) < count:
        end = skip(b, at)
        spans.append((at, end))
        at = end
    return spans


def uint(b, at):
    major, value, _ = head(b, at)
    assert major == 0
    return value


def byte_string(b, at):
    major, value, start = head(b, at)
    assert major == 2 and value is not None
    return bytes(b[start:start + value])


def number(a, at):
    """A base 128 pointer number and its end."""
    value = 0
    while True:
        byte = a[at]
        at += 1
        value = value << 7 | byte & 0x7F
        if byte < 0x80:
            return value, at


def shortest(value):
    out = [value & 0x7F]
    while value >= 0x80:
        value >>= 7
        out.append(0x80 | value & 0x7F)
    return bytes(reversed(out))


def network(a):
    return "mainnet" if a[0] & 1 else "testnet"


def shelley(a):
    """The reading and the ledger bytes of a Shelley address."""
    header = a[0]
    assert header & 0x8E == 0
    payment = f"{'script' if header & 0x10 else 'key'}:{a[1:29].hex()}"
    if not header & 0x40:
        assert len(a) >= 57
        stake = f"base:{'script' if header & 0x20 else 'key'}:{a[29:57].hex()}"
        ledger = a[:57]
    elif header & 0x20:
        stake, ledger = "null", a[:29]
    else:
        slot, at = number(a, 29)
        tx, at = number(a, at)
        cert, at = number(a, at)
        if slot >= 2**32 or tx >= 2**16 or cert >= 2**16:
            slot, tx, cert = 0, 0, 0
        stake = f"pointer:{slot}.{tx}.{cert}"
        ledger = a[:29] + shortest(slot) + shortest(tx) + shortest(cert)
    assert len(a) >= 29
    return f"shelley {network(a)} {payment} {stake}", ledger


def byron(a):
    """The reading and the ledger bytes of a Byron address."""
    assert a[0] == 0x82 and skip(a, 0) == len(a)
    tagged, checksum = items(a, 0)
    major, tag, start = head(a, tagged[0])
    assert major == 6 and tag == 24
    body = byte_string(a, start)
    assert uint(a, checksum[0]) == binascii.crc32(body)
    root, attributes, kind = items(body, 0)
    root = byte_string(body, root[0])
    assert len(root) == 28
    magic, path, unknown = None, None, 0
    pairs = items(body, attributes[0])
    for key, value in zip(pairs[::2], pairs[1::2]):
        key, value = uint(body, key[0]), byte_string(body, value[0])
        if key == 1:
            path = len(byte_string(value, 0))
        elif key == 2:
            magic = uint(value, 0)
        else:
            unknown += len(value)
    kind = {0: "verkey", 2: "redeem"}[uint(body, kind[0])]
    where = "mainnet" if magic is None else "testnet"
    reading = (
        f"byron {where} {root.hex()} {kind} magic={'-' if magic is None else magic} "
        f"path={'-' if path is None else path} unknown={unknown}"
    )
    return reading, a


def payment_vector(name, source, kind, data):
    if data[0] == 0x82:
        reading, ledger = byron(data)
        text = base58(ledger)
    else:
        reading, ledger = shelley(data)
        text = bech32("addr" if data[0] & 1 else "addr_test", ledger)
    return {"name": name, "source": source, "kind": kind, "bytes": data.hex(), "ledger": ledger.hex(),
            "expect": reading, "text": text}


def reward_vector(name, source, data):
    assert data[0] & 0xEE == 0xE0 and len(data) == 29
    reading = f"reward {network(data)} {'script' if data[0] & 0x10 else 'key'}:{data[1:].hex()}"
    return {"name": name, "source": source, "bytes": data.hex(), "expect": reading,
            "text": bech32("stake" if data[0] & 1 else "stake_test", data)}


def cip19():
    """The CIP-19 vectors, whose readings follow from the CIP's keys, script and type table."""
    text = fetch(CIP19).decode()
    keys = {}
    for name in ["addr_vk", "stake_vk", "script"]:
        value = re.search(rf"`({name}1[0-9a-z]+)`", text).group(1)
        keys[name] = bech32_bytes(value)[1]
    pay = hashlib.blake2b(keys["addr_vk"], digest_size=28).hexdigest()
    stake = hashlib.blake2b(keys["stake_vk"], digest_size=28).hexdigest()
    script = keys["script"].hex()
    assert "(2498243, 27, 3)" in text
    readings = {
        0: (f"key:{pay}", f"base:key:{stake}"),
        1: (f"script:{script}", f"base:key:{stake}"),
        2: (f"key:{pay}", f"base:script:{script}"),
        3: (f"script:{script}", f"base:script:{script}"),
        4: (f"key:{pay}", "pointer:2498243.27.3"),
        5: (f"script:{script}", "pointer:2498243.27.3"),
        6: (f"key:{pay}", "null"),
        7: (f"script:{script}", "null"),
    }
    payments, rewards = [], []
    for where in ["mainnet", "testnet"]:
        block = text[text.index(f"\n{where}:\n"):]
        for kind, value in re.findall(r"type-(\d\d): (\w+)", block)[:10]:
            kind, name = int(kind), f"cip19-{where}-type-{kind}"
            data = bech32_bytes(value)[1]
            source = f"CIP-19 test vector {where} type-{kind:02}"
            if kind >= 14:
                expect = f"reward {where} " + (f"key:{stake}" if kind == 14 else f"script:{script}")
                vector = reward_vector(name, source, data)
                rewards.append(vector)
            else:
                expect = f"shelley {where} {readings[kind][0]} {readings[kind][1]}"
                vector = payment_vector(name, source, 7, data)
                payments.append(vector)
            assert vector["expect"] == expect and vector["text"] == value, name
    assert len(payments) == 16 and len(rewards) == 4
    return payments, rewards


def shelley_golden():
    """The golden addresses of cardano-ledger: mock hashes (lower-case names) and real ones."""
    text = fetch(LEDGER + SHELLEY_GOLDEN).decode()
    key = "01020304a1a2a3a4a5a6a7a8a9b0b1b2b3b4b5b6b7b8b9c0c1c2c3c4"
    script = "05060708b5b6b7b8d5d6d7d8d9e0e1e2e3e4e5e6e7e8e9f0f1f2f3f4"
    pointer = "81000203"
    assert key in text and script in text and f'ptrHex = "{pointer}"' in text
    mock = {
        "addrBaseKK": "00" + key + key, "addrBaseSK": "10" + script + key, "addrBaseKS": "20" + key + script,
        "addrBaseSS": "30" + script + script, "addrPtrK": "40" + key + pointer, "addrPtrS": "50" + script + pointer,
        "addrEnterpriseK": "60" + key, "addrEnterpriseS": "70" + script,
    }
    payments = [payment_vector(f"golden-{name}", f"cardano-ledger golden Address.hs, {name}", 7, bytes.fromhex(hex_))
                for name, hex_ in mock.items()]
    real = [
        "608a4d111f71a79169c50bcbc27e1e20b6e13e87ff8f33edc3cab419d4",
        "008a4d111f71a79169c50bcbc27e1e20b6e13e87ff8f33edc3cab419d408b2d658668c2e341ee5bda4477b63c5aca7ec7ae4e3d196163556a4",
        "408a4d111f71a79169c50bcbc27e1e20b6e13e87ff8f33edc3cab419d481000203",
        "618a4d111f71a79169c50bcbc27e1e20b6e13e87ff8f33edc3cab419d4",
        "018a4d111f71a79169c50bcbc27e1e20b6e13e87ff8f33edc3cab419d408b2d658668c2e341ee5bda4477b63c5aca7ec7ae4e3d196163556a4",
        "418a4d111f71a79169c50bcbc27e1e20b6e13e87ff8f33edc3cab419d481000203",
        "82d818582183581c4bf3c2ee56bfef278d65f7388c46efa12a1069698e474f77adf0cf6aa0001ab4aad9a5",
    ]
    for i, hex_ in enumerate(real):
        assert f'"{hex_}"' in text
        payments.append(payment_vector(f"golden-shelley-crypto-{i}", "cardano-ledger golden Address.hs", 7,
                                       bytes.fromhex(hex_)))
    rewards = []
    for name, hex_ in [("rewardAcntK", "e0" + key), ("rewardAcntS", "f0" + script)]:
        rewards.append(reward_vector(f"golden-{name}", f"cardano-ledger golden Address.hs, {name}", bytes.fromhex(hex_)))
    hex_ = "e008b2d658668c2e341ee5bda4477b63c5aca7ec7ae4e3d196163556a4"
    assert f'"{hex_}"' in text
    rewards.append(reward_vector("golden-reward-shelley-crypto", "cardano-ledger golden Address.hs", bytes.fromhex(hex_)))
    return payments, rewards


def byron_golden():
    vectors = []
    for name in ["Address", "Address0", "Address1", "Address2", "Address3", "Address4"]:
        dump = fetch(LEDGER + BYRON_GOLDEN + name).decode()
        data = bytes.fromhex("".join(line.partition(":")[2] for line in dump.splitlines()))
        vectors.append(payment_vector(f"golden-byron-{name}", f"cardano-ledger golden/cbor/common/{name}", 1, data))
    return vectors


def byron_block_outputs(block):
    """The address items of the outputs of a stored Byron main block `[1, [header, body, extra]]`."""
    _, main = items(block, 0)
    body = items(block, main[0])[1]
    payload = items(block, body[0])[0]
    for tx_aux in items(block, payload[0]):
        tx = items(block, tx_aux[0])[0]
        for output in items(block, items(block, tx[0])[1][0]):
            start, end = items(block, output[0])[0]
            yield block[start:end]


def pallas():
    vectors, seen = [], set()
    for name in PALLAS_BLOCKS:
        block = bytes.fromhex(fetch(f"{PALLAS}{name}.block").decode().strip())
        for i, data in enumerate(byron_block_outputs(block)):
            if data not in seen:
                seen.add(data)
                vectors.append(payment_vector(f"pallas-{name}-{i}", f"pallas test_data/{name}.block, output {i}", 1, data))
    return vectors


def chain():
    payments, rewards = [], []
    for name, where, chunk, slot, kind, hex_ in CHAIN:
        source = f"public Vector {where}, ImmutableDB chunk {chunk:05d}" + ("" if slot is None else f", slot {slot}")
        data = bytes.fromhex(hex_)
        if data[0] & 0xE0 == 0xE0:
            rewards.append(reward_vector(name, source, data))
        else:
            payments.append(payment_vector(name, source, kind, data))
    return payments, rewards


def refused_texts(payments, rewards):
    """Texts that from_text refuses, with the error that names why. Their checksums are valid."""
    by_name = {v["name"]: bytes.fromhex(v["bytes"]) for v in payments + rewards}
    testnet, mainnet = by_name["cip19-testnet-type-00"], by_name["cip19-mainnet-type-00"]
    reward, byron_address = by_name["cip19-mainnet-type-14"], by_name["golden-byron-Address1"]
    enterprise = by_name["cip19-mainnet-type-06"]
    text = fetch(CIP19).decode()
    key = re.search(r"`(addr_vk1[0-9a-z]+)`", text).group(1)
    spec = fetch(LEDGER + ADDRESS_SPEC).decode()
    junk = "".join(re.findall(r'\\?([0-9A-F]{40,})\\?', spec[spec.index("addressWithExtraneousBytes ::"):]))
    assert junk.startswith("01AA5C8B")
    broken = byron_address[:-1] + bytes([byron_address[-1] ^ 1])
    values = fives(enterprise)
    cases = [
        ("testnet-address-mainnet-prefix", bech32("addr", testnet), "Prefix"),
        ("mainnet-address-testnet-prefix", bech32("addr_test", mainnet), "Prefix"),
        ("reward-address-payment-prefix", bech32("addr", reward), "Prefix"),
        ("payment-address-reward-prefix", bech32("stake", enterprise), "Prefix"),
        ("mainnet-reward-testnet-prefix", bech32("stake_test", reward), "Prefix"),
        ("byron-address-in-bech32", bech32("addr", byron_address), "Prefix"),
        ("verification-key", key, "Prefix"),
        ("unknown-prefix", bech32("addr_shared", enterprise), "Prefix"),
        ("bech32m-checksum", bech32_values("addr", values, 0x2BC830A3), "Bech32"),
        ("nonzero-padding", bech32_values("addr", values[:-1] + [values[-1] | 1]), "Bech32"),
        ("extra-padding-group", bech32_values("addr", fives(enterprise[:5]) + [0]), "Bech32"),
        ("flipped-character", bech32("addr", enterprise)[:-1] + ("q" if bech32("addr", enterprise)[-1] != "q" else "p"), "Bech32"),
        ("mixed-case", bech32("addr", enterprise)[:5] + bech32("addr", enterprise)[5:].upper(), "Bech32"),
        ("truncated-payload", bech32("addr", enterprise[:-1]), "Truncated"),
        ("empty-payload", bech32("addr", b""), "Truncated"),
        ("trailing-byte", bech32("addr", enterprise + b"\0"), "Trailing"),
        ("ledger-extraneous-bytes", bech32("addr", bytes.fromhex(junk)), "Trailing"),
        ("bad-header-bit", bech32("addr", bytes([enterprise[0] | 2]) + enterprise[1:]), "Header"),
        ("byron-bad-checksum", base58(broken), "Checksum"),
        ("byron-truncated", base58(byron_address[:-3]), "Byron"),
        ("shelley-address-in-base58", base58(enterprise), "Base58"),
        ("base58-zero-character", base58(byron_address)[:-1] + "0", "Base58"),
        ("empty", "", "Base58"),
        ("hex", enterprise.hex(), "Base58"),
    ]
    return [{"name": name, "text": text, "error": error} for name, text, error in cases]


def main():
    payments, rewards = cip19()
    for more_payments, more_rewards in [shelley_golden(), (byron_golden(), []), (pallas(), []), chain()]:
        payments += more_payments
        rewards += more_rewards
    result = {"payments": payments, "rewards": rewards, "refused": refused_texts(payments, rewards)}
    OUT.write_text(json.dumps(result, indent=1) + "\n")
    print(f"{len(payments)} payment, {len(rewards)} reward and {len(result['refused'])} refused vectors")


if __name__ == "__main__":
    main()
