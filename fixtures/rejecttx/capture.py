#!/usr/bin/env python3
"""Capture what a stock cardano-node answers over LocalTxSubmission to transactions that it must
refuse, on a private loopback-only chain, and what Ogmios 7.0.0 in front of it answers. No key signs
anything: the genesis funds of the devnet are at addresses without any private key here, setup
transactions are witnessed only by native scripts that hold on their own, and every captured
transaction is invalid.

    capture.py devnet --node 10.1.4|10.5.3|11.2.4 --protocol N --out DIR
    capture.py chain --out FILE     as COMMAND of `reference.py --network prime-testnet`

`devnet` writes DIR/cases.json with the setup and refused transactions and their `error` bytes, and
the configuration, genesis files and profile manifest of the chain: Babbage below protocol 9,
Conway from it on. A DIR/cases.json that is there already is kept: its transactions are submitted
again and the node must answer them as recorded. DIR/ogmios.json holds the `error` of Ogmios's
`submitTransaction` for each case. DIR/evaluate.json holds requests of `evaluateTransaction` with
`additionalUtxo` forms, on the chain before the setup, and Ogmios's `result` or `error`. The node
release, the genesis files of Vector testnet (the base of the devnet, with deposits, a genesis
stake pool and two committee members of its own) and `reference.py` are those of tools/reference.
"""

import argparse
import hashlib
import http.client
import json
import os
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
import zlib
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(REPO / "tools" / name) for name in ("reference", "clients", "apilab")]
import ogmios  # noqa: E402  Ogmios processes and their JSON-RPC client
import ogmios7  # noqa: E402  the pinned Ogmios 7.0.0
import reference  # noqa: E402  the pinned node releases and profile files

# The protocol magic of the Byron genesis of Vector testnet, whose delegation certificates bind it.
MAGIC = 764824073
START = 1767225600  # 2026-01-01T00:00:00Z
ERAS = {"Babbage": 5, "Conway": 6}
NET_MARK = "MARROW_REJECT_NETNS"


def blake2b(data, size=32):
    return hashlib.blake2b(data, digest_size=size).digest()


def key_hash(vkey):
    return blake2b(vkey, 28)


class Tag:
    def __init__(self, number, value):
        self.number, self.value = number, value


class Raw:
    def __init__(self, data):
        self.data = data


def head(major, value):
    if value < 24:
        return bytes([major << 5 | value])
    size = next(size for size in (1, 2, 4, 8) if value < 1 << 8 * size)
    return bytes([major << 5 | 23 + size.bit_length()]) + value.to_bytes(size, "big")


def enc(item):
    if isinstance(item, Raw):
        return item.data
    if isinstance(item, Tag):
        return head(6, item.number) + enc(item.value)
    if isinstance(item, bool):
        return b"\xf5" if item else b"\xf4"
    if item is None:
        return b"\xf6"
    if isinstance(item, int):
        return head(0, item) if item >= 0 else head(1, -1 - item)
    if isinstance(item, bytes):
        return head(2, len(item)) + item
    if isinstance(item, str):
        data = item.encode()
        return head(3, len(data)) + data
    if isinstance(item, (list, tuple)):
        return head(4, len(item)) + b"".join(map(enc, item))
    if isinstance(item, dict):
        return head(5, len(item)) + b"".join(enc(k) + enc(v) for k, v in item.items())
    raise TypeError(item)


def item_end(data, at):
    """The offset after the CBOR item at `at`."""
    major, low = data[at] >> 5, data[at] & 31
    at += 1
    if low < 24:
        value = low
    elif low < 28:
        size = 1 << (low - 24)
        if at + size > len(data):
            raise IndexError
        value = int.from_bytes(data[at:at + size], "big")
        at += size
    else:
        value = None
    if major in (0, 1, 7):
        return at
    if major in (2, 3) and value is not None:
        return at + value
    if major == 6:
        return item_end(data, at)
    if value is None:
        while data[at] != 0xFF:
            at = item_end(data, at)
        return at + 1
    for _ in range(value * (2 if major == 5 else 1)):
        at = item_end(data, at)
    return at


def items(data):
    """The raw members of an array, or the raw keys and values of a map."""
    major, low = data[0] >> 5, data[0] & 31
    at = 1 + (0 if low < 24 else 1 << (low - 24) if low < 28 else 0)
    count = low if low < 24 else int.from_bytes(data[1:at], "big") if low < 28 else None
    if count is not None and major == 5:
        count *= 2
    out = []
    while (count is None and data[at] != 0xFF) or (count is not None and len(out) < count):
        end = item_end(data, at)
        out.append(data[at:end])
        at = end
    return out


def number(data):
    low = data[0] & 31
    return low if low < 24 else int.from_bytes(data[1:1 + (1 << (low - 24))], "big")


class Closed(Exception):
    """The node closed the connection instead of answering: it did not decode the message."""


class Node:
    """The node-to-client connection of a stock node: handshake and LocalTxSubmission."""

    def __init__(self, path, magic):
        self.path, self.magic = path, magic
        self.connect()

    def connect(self):
        path, magic = self.path, self.magic
        self.socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.socket.settimeout(60)
        self.socket.connect(str(path))
        self.buffers = {}
        versions = {0x8000 | v: [magic, False] for v in range(16, 24)}
        self.send(0, [0, versions])
        reply = self.receive(0)
        if items(reply)[0] != b"\x01":
            raise SystemExit(f"handshake refused: {reply.hex()}")

    def send(self, protocol, message):
        data = enc(message)
        for at in range(0, len(data), 12000):
            part = data[at:at + 12000]
            self.socket.sendall(struct.pack(">IHH", 0, protocol, len(part)) + part)

    def exactly(self, size):
        data = bytearray()
        while len(data) < size:
            chunk = self.socket.recv(size - len(data))
            if not chunk:
                raise Closed
            data += chunk
        return bytes(data)

    def receive(self, protocol):
        buffer = self.buffers.setdefault(protocol, bytearray())
        while True:
            try:
                end = item_end(buffer, 0) if buffer else None
            except IndexError:
                end = None
            if end is not None and end <= len(buffer):
                message = bytes(buffer[:end])
                del buffer[:end]
                return message
            _, kind, size = struct.unpack(">IHH", self.exactly(8))
            self.buffers.setdefault(kind & 0x7FFF, bytearray()).extend(self.exactly(size))

    def submit(self, era, tx):
        """None if the node accepts the transaction, else the `error` bytes of MsgRejectTx."""
        self.send(6, [0, [ERAS[era], Tag(24, tx)]])
        reply = self.receive(6)
        if reply == b"\x81\x01":
            return None
        if reply[:2] != b"\x82\x02":
            raise SystemExit(f"LocalTxSubmission answered {reply[:64].hex()}")
        return reply[2:]


# --- transactions ---------------------------------------------------------------------------------

KEY1, KEY2, KEY3 = (bytes([n]) * 32 for n in (1, 2, 3))
ALWAYS = [1, []]
SIGNED = [0, key_hash(KEY1)]
EXPIRED = [5, 0]
PLUTUS_V1 = bytes.fromhex("4d01000033222220051200120011")
PLUTUS_V3 = bytes.fromhex("450100002499")


def script_hash(language, script):
    body = enc(script) if language == 0 else script
    return blake2b(bytes([language]) + body, 28)


def enterprise(credential, script=False, network=0):
    return bytes([(0x70 if script else 0x60) | network]) + credential


def reward(credential, script=False, network=0):
    return bytes([(0xF0 if script else 0xE0) | network]) + credential


def bootstrap(attributes):
    """A Byron address of this network with the given attribute bytes."""
    payload = [b"\x07" * 28, {1: enc(attributes), 2: enc(MAGIC)}, 0]
    wrapped = enc(payload)
    return enc([Tag(24, wrapped), zlib.crc32(wrapped)])


def genesis_in(address):
    return [blake2b(address), 0]


def output(address, value, datum=None, script=None):
    if datum is None and script is None:
        return [address, value]
    out = {0: address, 1: value}
    if datum is not None:
        out[2] = datum
    if script is not None:
        language, program = script
        out[3] = Tag(24, enc([language, Raw(enc(program)) if language == 0 else program]))
    return out


def datum_hash(value):
    return [0, blake2b(enc(value))]


def inline(value):
    return [1, Tag(24, enc(value))]


def redeemers(era, entries):
    """(purpose, index, data, memory, steps) as the witness set of the era holds them."""
    if era == "Conway":
        return {(p, i): [d, [m, s]] for p, i, d, m, s in entries}
    return [[p, i, d, [m, s]] for p, i, d, m, s in entries]


class Chain:
    """Builds transactions of one era; inputs are [id, index] pairs."""

    def __init__(self, era):
        self.era = era

    def inputs(self, pairs):
        pairs = sorted(pairs)
        return Tag(258, pairs) if self.era == "Conway" else pairs

    def set(self, members):
        return Tag(258, members) if self.era == "Conway" else members

    def tx(self, inputs, outputs, fee, body=None, witnesses=None, valid=True, aux=None):
        fields = {0: self.inputs(inputs), 1: outputs, 2: fee, **(body or {})}
        wits = {}
        for key, value in (witnesses or {}).items():
            if key == 0:
                value = self.set([[k, bytes(64)] for k in value])
            elif key in (1, 3, 6, 7, 4):
                value = self.set(value)
            elif key == 5:
                value = redeemers(self.era, value)
            wits[key] = value
        return enc([fields, wits, valid, aux])


def tx_id(tx):
    return blake2b(items(tx)[0])


def devnet_funds():
    funds = {
        "funder": (enterprise(script_hash(0, ALWAYS), True), 10**15),
        "key1": (enterprise(key_hash(KEY1)), 10**12),
        "key2": (enterprise(key_hash(KEY2)), 10**12),
        "signed": (enterprise(script_hash(0, SIGNED), True), 10**12),
        "expired": (enterprise(script_hash(0, EXPIRED), True), 10**12),
        "plutus1": (enterprise(script_hash(1, PLUTUS_V1), True), 10**12),
        "plutus3": (enterprise(script_hash(3, PLUTUS_V3), True), 10**12),
    }
    return funds


ASSET_POLICY = script_hash(0, ALWAYS)
ASSET_NAME = b"token"
DATUM = 42


def always(n):
    """A native script that holds on its own, a different one for each `n`."""
    return [1, [ALWAYS] * n]


def scripted(script):
    """The credential of a native script."""
    return [1, script_hash(0, script)]


# The script credentials of the certificate cases. Setup registers REGISTERED and, in Conway,
# registers DREP as a DRep and resigns the committee member RESIGNED; MEMBER is a member as well.
REGISTERED, UNREGISTERED, DREP, MEMBER, RESIGNED, OUTSIDER = (ALWAYS, *map(always, range(1, 6)))
# The pool of the genesis `staking`, its VRF key hash, a pool that setup does not register and one
# that no certificate registers. Nobody holds their keys.
POOL, NEW_POOL, UNKNOWN_POOL = (key_hash(bytes([n]) * 32) for n in (9, 10, 11))
POOL_VRF = blake2b(bytes([9]) * 32)
KEY_DEPOSIT, POOL_DEPOSIT, MIN_POOL_COST = 2 * 10**6, 500 * 10**6, 10**6
TERM = 100  # the last epoch of the committee members that the devnet adds


def devnet_setup(chain, key_deposit, drep_deposit):
    """Valid transactions that only always-true scripts witness: outputs with assets, datums and
    reference scripts, two registered credentials, large reference scripts and, in Conway, a DRep
    and a resigned committee member."""
    funds = devnet_funds()
    funder, funded = funds["funder"]
    change = funder
    made = [
        output(enterprise(key_hash(KEY1)), [10**9, {ASSET_POLICY: {ASSET_NAME: 7}}]),
        output(enterprise(script_hash(1, PLUTUS_V1), True), 10**9, datum_hash(DATUM)),
        output(enterprise(script_hash(1, PLUTUS_V1), True), 10**9, inline(DATUM)),
        output(enterprise(key_hash(KEY2)), 10**9, script=(1, PLUTUS_V1)),
        output(enterprise(key_hash(KEY1)), 10**7),
        output(enterprise(script_hash(3, PLUTUS_V3), True), 10**9, datum_hash(DATUM)),
        output(enterprise(key_hash(KEY2)), 10**9, script=(0, ALWAYS)),
    ]
    fee = 10**7
    spent = 10**9 * 6 + 10**7 + 2 * key_deposit + fee
    certs = [[0, [1, script_hash(0, ALWAYS)]], [0, [0, key_hash(KEY3)]]]
    first = chain.tx([genesis_in(funder)], [output(change, funded - spent)] + made, fee,
                     body={4: chain.set(certs), 9: {ASSET_POLICY: {ASSET_NAME: 7}}},
                     witnesses={1: [ALWAYS]})
    setup = [first]
    ids = {"setup": tx_id(first), "change": [tx_id(first), 0]}
    balance = funded - spent
    big = [1, [[1, []]] * 5200]
    large = []
    for n in range(14):
        coin = 10**8
        balance -= coin + fee
        tx = chain.tx([ids["change"]], [output(change, balance), output(enterprise(key_hash(KEY2)), coin, script=(0, big))],
                      fee, witnesses={1: [ALWAYS]})
        setup.append(tx)
        ids["change"] = [tx_id(tx), 0]
        large.append([tx_id(tx), 1])
    first_id = tx_id(first)
    ids.update(tokens=[first_id, 1], hashed=[first_id, 2], inline=[first_id, 3], reference=[first_id, 4],
               small=[first_id, 5], hashed3=[first_id, 6], reference0=[first_id, 7], large=large)
    if chain.era == "Conway":
        balance -= drep_deposit + fee
        certs = [[16, scripted(DREP), drep_deposit, None], [15, scripted(RESIGNED), None]]
        tx = chain.tx([ids["change"]], [output(change, balance)], fee, body={4: chain.set(certs)},
                      witnesses={1: [ALWAYS, DREP, RESIGNED]})
        setup.append(tx)
        ids["change"] = [tx_id(tx), 0]
    ids["balance"] = balance
    return setup, ids


def certificate_cases(chain, ids, drep_deposit, case):
    """Refused certificates and withdrawals of script credentials, so that only a case with a key
    or a pool certificate lacks a signature. Each spends the change of setup and balances what its
    certificates pay and refund as the ledger counts them, also when a rule refuses them."""
    fee = 10**6
    home = enterprise(key_hash(KEY2))
    kd, dd, pd = KEY_DEPOSIT, drep_deposit, POOL_DEPOSIT
    reg, unreg = scripted(REGISTERED), scripted(UNREGISTERED)

    def certs(name, certificates, scripts=(), moved=0, withdrawals=(), valid=True, body=None, keys=None):
        fields = dict(body or {})
        if certificates:
            fields[4] = chain.set(certificates)
        if withdrawals:
            fields[5] = dict(withdrawals)
        witnesses = {1: [ALWAYS, *(script for script in scripts if script != ALWAYS)]}
        if keys:
            witnesses[0] = keys
        coin = ids["balance"] - fee - moved + sum(amount for _, amount in withdrawals)
        case(name, chain.tx([ids["change"]], [output(home, coin)], fee, body=fields, witnesses=witnesses,
                            valid=valid))

    def account(script, network=0):
        return reward(script_hash(0, script), True, network)

    def pool(operator, vrf=blake2b(b"new pool"), cost=MIN_POOL_COST, network=0, metadata=None):
        return [3, operator, vrf, 0, cost, Tag(30, [0, 1]), reward(key_hash(KEY2), network=network),
                chain.set([]), [], metadata]

    if chain.era == "Conway":
        certs("register-again", [[7, reg, kd]], moved=kd)
        certs("register-again-legacy", [[0, reg]], moved=kd)
        certs("register-wrong-deposit", [[7, unreg, kd + 1]], [UNREGISTERED], moved=kd)
        certs("deregister-unregistered", [[1, unreg]], [UNREGISTERED])
        certs("deregister-unregistered-refund", [[8, unreg, 5]], [UNREGISTERED])
        certs("deregister-wrong-refund", [[8, reg, 5]], moved=-kd)
        certs("delegate-unregistered", [[2, unreg, POOL]], [UNREGISTERED])
        certs("delegate-unknown-pool", [[2, reg, UNKNOWN_POOL]])
        certs("delegate-unknown-drep", [[9, reg, unreg]])
        certs("delegate-nothing-known", [[10, unreg, UNKNOWN_POOL, scripted(OUTSIDER)]], [UNREGISTERED])
        certs("register-delegate-nothing-known", [[13, reg, UNKNOWN_POOL, unreg, 5]], moved=kd)
        certs("drep-register-again", [[16, scripted(DREP), dd, None]], [DREP], moved=dd)
        certs("drep-register-again-wrong-deposit", [[16, scripted(DREP), 5, None]], [DREP], moved=dd)
        certs("drep-wrong-deposit", [[16, unreg, 5, None]], [UNREGISTERED], moved=dd)
        certs("drep-deregister-unknown", [[17, unreg, dd]], [UNREGISTERED])
        certs("drep-wrong-refund", [[17, scripted(DREP), 5]], [DREP], moved=-dd)
        certs("drep-update-unknown", [[18, unreg, None]], [UNREGISTERED])
        certs("committee-unknown", [[14, scripted(OUTSIDER), unreg]], [OUTSIDER])
        certs("committee-resigned", [[14, scripted(RESIGNED), unreg]], [RESIGNED])
        certs("committee-resign-unknown", [[15, scripted(OUTSIDER), None]], [OUTSIDER])
        certs("committee-resigned-in-transaction",
              [[15, scripted(MEMBER), None], [14, scripted(MEMBER), unreg]], [MEMBER])
        # The ledger applies a refused certificate and runs the next one on the result.
        certs("deregistered-despite-refund", [[8, reg, 5], [2, reg, POOL]], moved=-kd)
        certs("registered-despite-deposit", [[7, unreg, 5], [2, unreg, POOL], [1, unreg]], [UNREGISTERED])
        certs("drep-registered-despite-deposit", [[16, unreg, 5, None], [17, unreg, 5], [17, unreg, dd]],
              [UNREGISTERED], moved=dd - 5)
        certs("deregister-twice", [[1, reg], [8, reg, kd]], moved=-2 * kd)
        certs("drep-deregister-twice", [[17, scripted(DREP), dd], [17, scripted(DREP), 5]], [DREP], moved=-2 * dd)
        three = [[7, reg, kd], [1, unreg], [17, unreg, dd]]
    else:
        certs("register-again", [[0, reg]], moved=kd)
        certs("register-again-key", [[0, [0, key_hash(KEY3)]]], moved=kd)
        certs("deregister-unregistered", [[1, unreg]], [UNREGISTERED])
        certs("delegate-unregistered", [[2, unreg, POOL]], [UNREGISTERED])
        certs("delegate-unknown-pool", [[2, reg, UNKNOWN_POOL]])
        certs("delegate-nothing-known", [[2, unreg, UNKNOWN_POOL]], [UNREGISTERED])
        certs("deregistered-then-delegate", [[1, reg], [2, reg, POOL]], moved=-kd)
        certs("registered-despite-failure", [[2, unreg, POOL], [0, unreg], [2, unreg, POOL], [1, unreg]],
              [UNREGISTERED])
        certs("deregister-twice", [[1, reg], [1, reg]], moved=-2 * kd)
        three = [[0, reg], [1, unreg], [2, unreg, UNKNOWN_POOL]]
    certs("three-certificates", three, [UNREGISTERED], moved=kd)
    certs("certificates-and-withdrawal", three, [UNREGISTERED], moved=kd, withdrawals=[(account(REGISTERED), 73)])

    # Pool certificates lack the signatures of their keys.
    certs("pool-retire-unknown", [[4, UNKNOWN_POOL, 100]])
    certs("pool-retire-epoch", [[4, POOL, 0]])
    certs("pool-retire-epoch-past-limit", [[4, POOL, 19]])
    certs("pool-low-cost", [pool(NEW_POOL, cost=1)], moved=pd)
    certs("pool-wrong-network", [pool(NEW_POOL, network=1)], moved=pd)
    certs("pool-long-metadata", [pool(NEW_POOL, metadata=["https://example.com", bytes(33)])], moved=pd)
    certs("pool-every-rule", [pool(NEW_POOL, cost=1, network=1, metadata=["https://example.com", bytes(33)])],
          moved=pd)
    certs("pool-update-low-cost", [pool(POOL, cost=1)])
    certs("pool-vrf-reused", [pool(NEW_POOL, vrf=POOL_VRF)], moved=pd)
    certs("pool-vrf-reused-in-transaction", [pool(NEW_POOL), pool(UNKNOWN_POOL)], moved=2 * pd)
    certs("pool-retired-in-transaction", [pool(NEW_POOL), [4, NEW_POOL, 1]], moved=pd)

    certs("withdrawal-unregistered", [], [UNREGISTERED], withdrawals=[(account(UNREGISTERED), 0)])
    certs("wrong-network-and-missing-withdrawals", [], [UNREGISTERED],
          withdrawals=[(account(REGISTERED, 1), 0), (account(UNREGISTERED), 5)])
    certs("withdrawal-unregistered-key", [], withdrawals=[(reward(key_hash(KEY1)), 5)])
    certs("withdrawal-then-deregistration", [[1, reg]], moved=-kd, withdrawals=[(account(REGISTERED), 73)])

    # Only a transaction that claims to pass its scripts runs the certificate rules.
    certs("certificate-of-failing-scripts", [[1, unreg]], [UNREGISTERED], valid=False)
    # With another failure the node runs no script, so it does not state the claim.
    certs("flagged-invalid-and-unbalanced", [], moved=5, valid=False)
    certs("certificate-and-expired", [[1, unreg]], [UNREGISTERED], body={3: 0})
    certs("certificate-and-bad-signature", [[1, unreg]], [UNREGISTERED], keys=[KEY1])
    certs("certificate-and-missing-key", [[1, [0, key_hash(KEY1)]]])

    # More failures than the ledger writes in a definite list.
    many = [always(n) for n in range(10, 35)]
    certs("many-failures", [[1, scripted(script)] for script in many], many)
    certs("many-failures-and-withdrawal", [[1, scripted(script)] for script in many[:24]], many[:24],
          withdrawals=[(account(REGISTERED), 73)])


def devnet_cases(chain, era, ids, release, drep_deposit):
    funds = devnet_funds()
    funder, _ = funds["funder"]
    k1, c1 = funds["key1"]
    k2, c2 = funds["key2"]
    key_in, key_coin = genesis_in(k1), c1
    fee = 10**6
    home = enterprise(key_hash(KEY2))

    def pay(inputs=None, outputs=None, fee=fee, coin=key_coin, **kw):
        return chain.tx(inputs or [key_in], outputs if outputs is not None else [output(home, coin - fee)], fee, **kw)

    cases = []

    def case(name, tx):
        cases.append((name, tx))

    case("missing-key", pay())
    case("bad-signature", pay(witnesses={0: [KEY1]}))
    case("bad-signatures", pay([key_in, genesis_in(k2)], coin=c1 + c2, witnesses={0: [KEY3, KEY2, KEY1]}))
    case("all-inputs-spent", pay([[bytes(32), 0]], witnesses={0: [KEY1]}))
    case("some-inputs-missing", pay([key_in, [bytes(32), 3]]))
    case("fee-too-small", pay(outputs=[output(home, key_coin)], fee=0))
    case("unbalanced", pay(outputs=[output(home, key_coin)]))
    case("expired", pay(body={3: 0}))
    case("not-yet-valid", pay(body={8: 100}))
    case("no-inputs", chain.tx([], [output(home, 10**6)], fee))
    case("wrong-network", pay(outputs=[output(enterprise(key_hash(KEY2), network=1), key_coin - fee)]))
    case("wrong-network-body", pay(body={15: 1}))
    case("small-outputs", pay(outputs=[output(home, 5), output(home, 7), output(home, key_coin - fee - 12)]))
    many = {bytes([n]) + bytes(31): 1 for n in range(150)}
    other = {bytes([n]) + b"x" * 31: 1 for n in range(150)}
    case("big-output", pay(outputs=[output(home, [key_coin - fee, {ASSET_POLICY: many}])],
                           body={9: {ASSET_POLICY: many}}, witnesses={1: [ALWAYS]}))
    case("big-outputs", pay(outputs=[output(home, [10**9, {ASSET_POLICY: many}]),
                                     output(home, [key_coin - fee - 10**9, {ASSET_POLICY: other}])],
                            body={9: {ASSET_POLICY: {**many, **other}}}, witnesses={1: [ALWAYS]}))
    case("tx-too-big", pay(outputs=[output(home, 10**7)] * 500 + [output(home, key_coin - fee - 500 * 10**7)]))
    case("bootstrap-attributes", pay(outputs=[output(bootstrap(b"d" * 80), key_coin - fee)]))
    case("extraneous-script", pay(witnesses={1: [ALWAYS]}))
    signed_in, signed_coin = genesis_in(funds["signed"][0]), funds["signed"][1]
    case("missing-script", pay([signed_in], coin=signed_coin))
    case("failed-native-script", pay([signed_in], coin=signed_coin, witnesses={1: [SIGNED]}))
    expired_in = genesis_in(funds["expired"][0])
    case("expired-script", pay([expired_in], coin=funds["expired"][1], witnesses={1: [EXPIRED]}))
    case("missing-mint-script", pay(outputs=[output(home, [key_coin - fee, {bytes(28): {b"a": 1}}])],
                                    body={9: {bytes(28): {b"a": 1}}}))
    case("unbalanced-mint", pay(body={9: {ASSET_POLICY: {b"b": 5, b"a": -1}}}, witnesses={1: [ALWAYS]}))
    plutus_in = genesis_in(funds["plutus1"][0])
    case("unspendable-input", pay([plutus_in], coin=funds["plutus1"][1], witnesses={3: [PLUTUS_V1]}))
    if era == "Conway":
        plutus3_in = genesis_in(funds["plutus3"][0])
        case("v3-spend-without-redeemer", pay([plutus3_in], coin=funds["plutus3"][1], witnesses={7: [PLUTUS_V3]}))
    case("mint-without-redeemer", pay(outputs=[output(home, [key_coin - fee, {script_hash(1, PLUTUS_V1): {b"a": 1}}])],
                                      body={9: {script_hash(1, PLUTUS_V1): {b"a": 1}}}, witnesses={3: [PLUTUS_V1]}))
    case("extra-redeemer", pay(witnesses={5: [(1, 0, 0, 10, 10)]}))
    case("ex-units-too-big", pay(witnesses={5: [(1, 0, 0, 10**12, 10**15)]}))
    case("supplemental-datum", pay(witnesses={4: [DATUM]}))
    case("missing-datum", pay([ids["hashed"]], coin=10**9, witnesses={3: [PLUTUS_V1], 5: [(0, 0, 0, 10, 10)]},
                              body={13: chain.inputs([ids["small"]])}))
    case("reference-script-extraneous", pay([ids["change"]], coin=ids["balance"], witnesses={1: [ALWAYS]},
                                            body={18: chain.inputs([ids["reference0"]])}))
    case("script-collateral", pay(witnesses={5: [(1, 0, 0, 10, 10)]}, body={13: chain.inputs([signed_in])}))
    case("collateral-assets", pay(witnesses={5: [(1, 0, 0, 10, 10)]}, body={13: chain.inputs([ids["tokens"]])}))
    case("collateral-return-assets", pay(witnesses={5: [(1, 0, 0, 10, 10)]},
                                         body={13: chain.inputs([ids["small"]]),
                                               16: output(home, [5 * 10**6, {ASSET_POLICY: {ASSET_NAME: 1}}])}))
    case("insufficient-collateral", pay(witnesses={5: [(1, 0, 0, 10, 10)]},
                                        body={13: chain.inputs([ids["small"]]), 16: output(home, 10**7 - 5), 17: 6}))
    case("too-many-collateral", pay(witnesses={5: [(1, 0, 0, 10, 10)]},
                                    body={13: chain.inputs([[bytes(32), n] for n in range(3)] + [ids["small"]])}))
    case("shared-reference-input", pay(body={18: chain.inputs([key_in])}))
    case("missing-aux-hash", pay(aux={1: "m"}))
    case("missing-aux-data", pay(body={7: bytes(32)}))
    case("conflicting-aux-hash", pay(body={7: bytes(32)}, aux={1: "x" * 65}))
    case("long-metadata", pay(body={7: blake2b(enc({1: "x" * 65}))}, aux={1: "x" * 65}))
    case("scripts-passed", pay(witnesses={0: [KEY1]}, valid=False))
    case("large-reference-scripts", chain.tx(ids["large"][:13] + [ids["large"][13]], [output(home, 14 * 10**8 - fee)], fee))
    if era == "Babbage":
        case("genesis-quorum", pay(outputs=[output(home, key_coin - fee)],
                                   body={4: [[6, [0, {(0, key_hash(KEY3)): 1}]]]}))
    else:
        case("treasury-value", pay(body={21: 5}))
        case("undelegated-withdrawal", pay(body={5: {reward(key_hash(KEY3)): 0}}))
        case("wrong-network-withdrawal", pay(body={5: {reward(script_hash(0, ALWAYS), True, 1): 0}},
                                             witnesses={1: [ALWAYS]}))
    # No missing signatures: these isolate the two withdrawal failures.
    single = reward(script_hash(0, REGISTERED), True)
    other = reward(script_hash(0, UNREGISTERED), True)
    for name, amounts, scripts in [
        ("incomplete-withdrawal", {single: 73}, [REGISTERED]),
        ("missing-reward-account", {other: 13}, [REGISTERED, UNREGISTERED]),
        ("mixed-withdrawals", {single: 73, other: 13}, [REGISTERED, UNREGISTERED]),
    ]:
        case(name, pay([ids["change"]], coin=ids["balance"] + sum(amounts.values()),
                       body={5: amounts}, witnesses={1: scripts}))
    certificate_cases(chain, ids, drep_deposit, case)
    return cases


def pieces(tx):
    """`tx` as repeated byte strings, so that the long run of clauses of a large native script
    takes one piece."""
    clause = enc([1, []])
    run = clause * 100
    if (at := tx.find(run)) < 0:
        return [{"n": 1, "hex": tx.hex()}]
    count = 0
    while tx.startswith(clause, at + count * len(clause)):
        count += 1
    rest = pieces(tx[at + count * len(clause):])
    return [{"n": 1, "hex": tx[:at].hex()}, {"n": count, "hex": clause.hex()}, *rest]


def unpieces(parts):
    """The transaction that `pieces` wrote."""
    return b"".join(bytes.fromhex(part["hex"]) * part["n"] for part in parts)


def run_cases(node, era, setup, cases):
    for tx in setup:
        if (error := node.submit(era, tx)) is not None:
            raise SystemExit(f"a setup transaction was refused: {error.hex()}")
    out = []
    for name, tx in cases:
        out.append({"name": name, "tx": tx.hex(), **answer(node, era, name, tx)})
    return out


def answer(node, era, name, tx):
    """What the node answers to a transaction that it refuses: `error`, or a closed connection."""
    try:
        error = node.submit(era, tx)
    except Closed:
        node.connect()
        print(f"{name}: connection closed", file=sys.stderr)
        return {"closed": True}
    if error is None:
        raise SystemExit(f"the node accepted the case {name}")
    print(f"{name}: {error.hex()[:96]}", file=sys.stderr)
    return {"error": error.hex()}


# --- Ogmios ---------------------------------------------------------------------------------------

OGMIOS_PORT = 1337  # free: the chain has a network namespace of its own


def connected(server):
    """Waits until Ogmios has its connection to the node."""
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline and server.process.poll() is None:
        try:
            if server.health()[1].get("connectionStatus") == "connected":
                return
        except (OSError, ValueError, http.client.HTTPException):
            pass
        time.sleep(0.2)
    raise SystemExit("ogmios did not connect to the node:\n" + Path(server.log).read_text()[-4000:])


def ogmios_reply(port, method, params):
    """The `result` or `error` member of Ogmios's reply to one request on a connection of its own."""
    with ogmios.Session(port, timeout=60) as session:
        reply = session.call(method, params)
    return {key: reply[key] for key in ("result", "error") if key in reply}


def submit_error(port, case):
    """The `error` of Ogmios's `submitTransaction` for a refused case, or None when it drops the
    connection as the node did."""
    try:
        return ogmios_reply(port, "submitTransaction", {"transaction": {"cbor": case["tx"]}})["error"]
    except ogmios.ClientError:
        if not case.get("closed"):
            raise
        return None


def evaluate_requests(tx):
    """Requests of `evaluateTransaction` with forms of `additionalUtxo` that Ogmios reads or
    refuses. `tx` spends the genesis output of the funder, which the chain holds."""
    funder, funded = devnet_funds()["funder"]
    held = {"transaction": {"id": blake2b(funder).hex()}, "index": 0, "address": funder.hex(),
            "value": {"ada": {"lovelace": funded}}}
    changed = {**held, "value": {"ada": {"lovelace": funded - 1}}}
    lists = {
        "pair-entry": [[{"txId": held["transaction"]["id"], "index": 0},
                        {"address": funder.hex(), "value": {"coins": funded}}]],
        "entry-without-transaction": [{key: value for key, value in held.items() if key != "transaction"}],
        "additional-utxo-object": {},
        "additional-utxo-text": "x",
        "additional-utxo-null": None,
        "unreadable-address": [{**held, "address": "addr_test1unreadable"}],
        "reward-account-address": [{**held, "address": reward(key_hash(KEY1)).hex()}],
        "repeated-entry-last-changed": [held, changed],
        "repeated-entry-last-held": [changed, held],
    }
    return {name: {"transaction": {"cbor": tx.hex()}, "additionalUtxo": value} for name, value in lists.items()}


# --- devnet --------------------------------------------------------------------------------------

def devnet(args):
    root = Path(os.environ.get("MARROW_CACHE") or Path.home() / ".cache/marrow/m0")
    manifest = json.loads(reference.MANIFEST.read_bytes())
    release = next(r for r in manifest["releases"] if r["node"] == args.node)
    pin = release["linux_x86_64"]
    tools = reference.unpacked(root, f"cardano-node-{args.node}", pin["url"], pin["sha256"],
                               ["./bin/cardano-node", "./bin/cardano-cli"])
    oracle = ogmios7.binary(root, fetch=True)
    vector = next(p for p in manifest["profiles"] if p["name"] == "vector-testnet")
    files = dict(reference.profile_files(root, vector))
    paths = {era: files[vector["genesis"][era]["path"]] for era in ("byron", "shelley", "alonzo", "conway")}
    if args.node.startswith("11."):
        # Node 11 requires the Conway genesis form of its release; preprod's one has it.
        preprod = next(p for p in manifest["profiles"] if p["name"] == "cardano-preprod")
        paths["conway"] = dict(reference.profile_files(root, preprod))[preprod["genesis"]["conway"]["path"]]
    # Every pinned file is here now: the chain runs with a loopback interface only.
    if not os.environ.get(NET_MARK):
        os.environ[NET_MARK] = "1"
        script = 'ip link set lo up && exec "$0" "$@"'
        os.execvp("unshare", ["unshare", "--user", "--map-root-user", "--net", "--", "sh", "-c", script,
                              sys.executable, *sys.argv])
    era = "Conway" if args.protocol >= 9 else "Babbage"
    out = args.out
    out.mkdir(parents=True, exist_ok=True)
    recorded = out / "cases.json"
    previous = json.loads(recorded.read_bytes()) if recorded.exists() else None

    shelley = json.loads(paths["shelley"].read_bytes())
    funds = devnet_funds()
    shelley.update(systemStart="2026-01-01T00:00:00Z", networkMagic=MAGIC, networkId="Testnet",
                   initialFunds={address.hex(): coin for address, coin in funds.values()})
    # The deposits, a pool and two committee members, for the certificate cases.
    shelley["protocolParams"].update(protocolVersion={"major": args.protocol, "minor": 0}, keyDeposit=KEY_DEPOSIT,
                                     poolDeposit=POOL_DEPOSIT, minPoolCost=MIN_POOL_COST)
    pool = {"publicKey": POOL.hex(), "vrf": POOL_VRF.hex(), "pledge": 0, "cost": MIN_POOL_COST, "margin": 0,
            "metadata": None, "owners": [], "relays": [],
            "rewardAccount": {"network": "Testnet", "credential": {"keyHash": key_hash(KEY2).hex()}}}
    shelley["staking"] = {"pools": {POOL.hex(): pool}, "stake": {}}
    conway = json.loads(paths["conway"].read_bytes())
    conway["committee"]["members"].update({f"scriptHash-{script_hash(0, m).hex()}": TERM for m in (MEMBER, RESIGNED)})
    byron = json.loads(paths["byron"].read_bytes())
    byron["startTime"] = START
    # Vector's balances take the whole supply: keep one address with a little coin.
    address = next(iter(byron["nonAvvmBalances"]))
    byron["nonAvvmBalances"] = {address: str(10**6)}
    if byron["protocolConsts"]["protocolMagic"] != MAGIC:
        raise SystemExit("the Byron genesis has another protocol magic")
    contents = {"byron": json.dumps(byron).encode(), "shelley": (json.dumps(shelley, indent=1) + "\n").encode(),
                "alonzo": paths["alonzo"].read_bytes(), "conway": (json.dumps(conway, indent=1) + "\n").encode()}
    hashes = {}
    for name, content in contents.items():
        path = out / f"{name}-genesis.json"
        path.write_bytes(content)
        # A Byron genesis is hashed in its canonical form; the others as their bytes stand.
        hashes[name] = subprocess.run([tools / "cardano-cli", "byron", "genesis", "print-genesis-hash", "--genesis-json", path],
                                      capture_output=True, text=True, check=True).stdout.strip() \
            if name == "byron" else blake2b(content).hex()

    forks = {name: 0 for name in ("Shelley", "Allegra", "Mary", "Alonzo", "Babbage")}
    if era == "Conway":
        forks["Conway"] = 0
    config = {"Protocol": "Cardano", "RequiresNetworkMagic": "RequiresNoMagic", "LastKnownBlockVersion-Major": 3,
              "LastKnownBlockVersion-Minor": 0, "LastKnownBlockVersion-Alt": 0, "ConsensusMode": "PraosMode",
              "EnableP2P": True, "PeerSharing": False, "TurnOnLogging": True, "TurnOnLogMetrics": False,
              "UseTraceDispatcher": True,
              "TraceOptions": {"": {"backends": ["Stdout HumanFormatUncoloured"], "severity": "Notice"}}}
    for name in ("Byron", "Shelley", "Alonzo", "Conway"):
        config[f"{name}GenesisFile"] = f"{name.lower()}-genesis.json"
        config[f"{name}GenesisHash"] = hashes[name.lower()]
    config.update({f"Test{name}HardForkAtEpoch": at for name, at in forks.items()})
    if args.node.startswith("11."):
        # Node 11 reads the configuration envelope; the flat form would also require a Dijkstra genesis.
        protocol = {key: value for key, value in config.items() if "Genesis" in key or key == "RequiresNetworkMagic"}
        testing = {key: value for key, value in config.items() if key.startswith("Test")}
        config = {"Version": 2, "MinNodeVersion": "11.2.0", "Configuration": {
            "Consensus": {"ConsensusMode": "PraosMode"}, "HermodTracing": reference.LAB_TRACING, "Protocol": protocol,
            "Testing": testing}}
    (out / "config.json").write_text(json.dumps(config, indent=1) + "\n")
    (out / "topology.json").write_text(json.dumps(reference.EMPTY_TOPOLOGY, indent=1) + "\n")

    def pinned(name, digest=None):
        data = (out / name).read_bytes()
        entry = {"path": name, "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
        return entry if digest is None else {**entry, "hash": digest}

    profile = {"name": "reject-devnet", "network_magic": MAGIC, "network_id": "Testnet", "requires_network_magic": False,
               "hard_fork_epochs": {name.lower(): at for name, at in forks.items()}, "consensus_mode": "PraosMode",
               "pbft_signature_threshold": "0.22", "peers": "p2p", "reference": {"node": args.node, "clients": []},
               "source": {"repository": "https://example.invalid/marrow-reject-devnet", "commit": "0" * 40,
                          "directory": "generated", "license": "Apache-2.0"},
               "genesis": {name: pinned(f"{name}-genesis.json", hashes[name]) for name in contents},
               "config": pinned("config.json"), "topology": pinned("topology.json")}
    (out / "manifest.json").write_text(json.dumps({"schema": "marrow-profiles/1", "releases": [release],
                                                   "profiles": [profile]}, indent=1) + "\n")

    run = Path(tempfile.mkdtemp(prefix="reject-devnet."))
    for name in ("config.json", "topology.json", *(f"{n}-genesis.json" for n in contents)):
        shutil.copyfile(out / name, run / name)
    log = open(run / "node.log", "wb")
    node = subprocess.Popen([tools / "cardano-node", "run", "--config", run / "config.json", "--topology",
                             run / "topology.json", "--database-path", run / "db", "--socket-path", run / "node.socket",
                             "--host-addr", "127.0.0.1", "--port", "3001"], stdout=log, stderr=log)
    try:
        for _ in range(120):
            if node.poll() is not None:
                raise SystemExit("the node stopped:\n" + (run / "node.log").read_text()[-4000:])
            if (run / "node.socket").exists():
                break
            time.sleep(0.5)
        time.sleep(1)
        client = Node(run / "node.socket", MAGIC)
        if previous:
            setup = [unpieces(parts) for parts in previous["setup"]]
            refused = [(case["name"], bytes.fromhex(case["tx"])) for case in previous["cases"]]
        else:
            chain = Chain(era)
            setup, ids = devnet_setup(chain, shelley["protocolParams"]["keyDeposit"], conway["dRepDeposit"])
            refused = devnet_cases(chain, era, ids, args.node, conway["dRepDeposit"])
        server = ogmios.Server(oracle, run / "node.socket", ogmios7.configuration(out / "config.json", run),
                               OGMIOS_PORT, run / "ogmios.log")
        try:
            connected(server)
            # Before the setup: Ogmios adds the outputs of the node's mempool to the additional ones.
            evaluations = {name: {"params": params, **ogmios_reply(server.port, "evaluateTransaction", params)}
                           for name, params in evaluate_requests(setup[0]).items()}
            cases = run_cases(client, era, setup, refused)
            if previous and cases != previous["cases"]:
                raise SystemExit("the node does not answer the cases of cases.json as recorded there")
            errors = {case["name"]: submit_error(server.port, case) for case in cases}
        finally:
            server.stop()
        if not previous:
            recorded.write_text(json.dumps(
                {"release": args.node, "era": era, "protocol": args.protocol, "slot": 0,
                 "setup": [pieces(tx) for tx in setup], "cases": cases}, indent=1) + "\n")
        (out / "ogmios.json").write_text(json.dumps(errors, indent=1) + "\n")
        (out / "evaluate.json").write_text(json.dumps(evaluations, indent=1) + "\n")
    finally:
        node.send_signal(signal.SIGINT)
        try:
            node.wait(timeout=30)
        except subprocess.TimeoutExpired:
            node.kill()
        shutil.rmtree(run, ignore_errors=True)


# --- real payments of Prime testnet ---------------------------------------------------------------

def real(slot):
    return (REPO / f"fixtures/admission/prime-testnet-{slot}.cbor").read_bytes()


def fields(data):
    """A map of small integer keys to raw values, in the order written."""
    pairs = items(data)
    return {number(pairs[i]): pairs[i + 1] for i in range(0, len(pairs), 2)}


def join(entries):
    return head(5, len(entries)) + b"".join(head(0, k) + v for k, v in entries.items())


def edit(tx, body=None, witnesses=None, valid=None, aux=None):
    """`tx` with fields of its body or witness set replaced (None removes one), its validity flag or
    its auxiliary data. Every other byte stays as the chain holds it."""
    parts = items(tx)
    for at, changes in ((0, body), (1, witnesses)):
        if changes is None:
            continue
        entries = fields(parts[at])
        for key, value in changes.items():
            if value is None:
                entries.pop(key, None)
            else:
                entries[key] = value if isinstance(value, bytes) else enc(value)
        parts[at] = join(entries)
    if valid is not None:
        parts[2] = enc(valid)
    if aux is not None:
        parts[3] = enc(aux)
    return head(4, len(parts)) + b"".join(parts)


def flipped(tx, field, position):
    """`tx` with one bit of the signature of witness `position` of witness field `field` flipped."""
    signature = items(items(fields(items(tx)[1])[field])[position])[1]
    broken = signature[:-1] + bytes([signature[-1] ^ 1])
    return tx.replace(signature, broken, 1)


def prime_cases():
    a, b, d = real(584847), real(585487), real(1015768)
    outputs = items(fields(items(a)[0])[1])
    (addr0, coin0), (addr1, coin1) = [items(output) for output in outputs]
    total = number(coin0) + number(coin1)

    def outputs_of(first, second):
        return [[Raw(addr0), first], [Raw(addr1), second]]

    mainnet = addr0[:2] + bytes([addr0[2] | 1]) + addr0[3:]
    input_id = items(items(fields(items(a)[0])[0])[0])[0]
    genesis = [
        ("real-bad-signature", flipped(a, 2, 0)),
        ("real-no-witness", edit(a, witnesses={2: None})),
        ("real-expired", edit(a, body={3: 1000})),
        ("real-not-yet-valid", edit(a, body={8: 10**9})),
        ("real-fee-zero", edit(a, body={2: 0})),
        ("real-missing-input", edit(a, body={0: [[Raw(input_id), 7]]})),
        ("real-network-body", edit(a, body={15: 1})),
        ("real-mainnet-output", edit(a, body={1: [[Raw(mainnet), Raw(coin0)], [Raw(addr1), Raw(coin1)]]})),
        ("real-small-output", edit(a, body={1: outputs_of(5, total - 5)})),
        ("real-extra-bad-key", edit(a, witnesses={0: [[KEY1, bytes(64)]]})),
        ("real-two-bad-signatures", edit(flipped(a, 2, 0), witnesses={0: [[KEY1, bytes(64)]]})),
        ("real-missing-aux-hash", edit(a, aux={1: "m"})),
        ("real-scripts-passed", edit(a, valid=False)),
        ("real-extraneous-script", edit(a, witnesses={1: [ALWAYS]})),
        ("real-extra-redeemer", edit(a, witnesses={5: [[1, 0, 0, [10, 10]]]})),
        ("real-extra-datum", edit(a, witnesses={4: [DATUM]})),
        ("real-unknown-parent", b),
    ]
    spent = [
        ("real-double-spend", a),
        ("real-bad-signature-2", flipped(b, 0, 1)),
        # The registration needs no witness in Babbage: only the payment key is required.
        ("real-missing-witness", edit(b, witnesses={0: None})),
        ("real-fee-changed", edit(b, body={2: number(fields(items(b)[0])[2]) + 1})),
    ]
    after = [
        ("real-change-bad-signature", flipped(d, 2, 0)),
    ]
    # (name, setup transactions accepted before it, transaction)
    return [(name, [], tx) for name, tx in genesis] + [(name, [a], tx) for name, tx in spent] \
        + [(name, [a, b], tx) for name, tx in after]


def prime(args):
    node = Node(os.environ["REFERENCE_SOCKET"], int(os.environ["REFERENCE_MAGIC"]))
    accepted, out = [], []
    for name, setup, tx in prime_cases():
        for step in setup[len(accepted):]:
            if (error := node.submit("Babbage", step)) is not None:
                raise SystemExit(f"a real payment was refused: {error.hex()}")
            accepted.append(step)
        out.append({"name": name, "setup": len(setup), "tx": tx.hex(), **answer(node, "Babbage", name, tx)})
    args.out.write_text(json.dumps({
        "release": "10.1.4", "era": "Babbage", "slot": int(os.environ["REFERENCE_TIP_SLOT"]) + 1,
        "setup": [pieces(tx) for tx in (real(584847), real(585487))], "cases": out}, indent=1) + "\n")


def main():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="mode", required=True)
    dev = sub.add_parser("devnet")
    dev.add_argument("--node", required=True, choices=["10.1.4", "10.5.3", "11.2.4"])
    dev.add_argument("--protocol", required=True, type=int)
    dev.add_argument("--out", required=True, type=Path)
    chain = sub.add_parser("chain")
    chain.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    if args.mode == "devnet":
        devnet(args)
    else:
        prime(args)


if __name__ == "__main__":
    main()
