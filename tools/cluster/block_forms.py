#!/usr/bin/env python3
"""The cases of block_offer.py for every encoding choice of a Conway block and transaction.

    block_forms.py [--protocol 9|10|11] [--only REGEX] [--alonzo FILE] > CASES.json

The base transactions use every field of a Conway body, witness set and auxiliary data, a
setup of blocks makes the state that they need, and each base is valid: every release adopts
it. A case is one base with one item of its body, witness set or auxiliary data (or, for the
block of several transactions, of a body segment, of the block array or of the header) in
another encoding, or with a repeated, reordered, extra or empty entry. The script data hash,
the auxiliary data hash and every signature are computed again over the changed bytes, so
only the changed encoding can make a node refuse the block. Names are BASE/PART/PATH:FORM;
PATH is the child indices of `block_offer.rewrite`.

--alonzo: the Alonzo genesis of the lab (default: the Vector testnet file of the profile cache),
whose PlutusV1 and PlutusV2 cost models enter the script data hash.
"""
import argparse
import json
import os
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import block_offer as bo  # noqa: E402

ADA = 1_000_000
FEE = 3 * ADA
FAR = 1_000_000_000  # a slot that no block of the lab reaches
UNITS = [1_000_000, 500_000_000]
TAG = bo.Tag

# PlutusV3 cost model of the lab (251 values, as create-testnet-data writes it for protocol 10).
V3_MODEL = [int(v) for v in """
100788,420,1,1,1000,173,0,1,1000,59957,4,1,11183,32,201305,8356,4,16000,100,16000,100,16000,100,16000,100,16000,
100,16000,100,100,100,16000,100,94375,32,132994,32,61462,4,72010,178,0,1,22151,32,91189,769,4,2,85848,123203,7305,
-900,1716,549,57,85848,0,1,1,1000,42921,4,2,24548,29498,38,1,898148,27279,1,51775,558,1,39184,1000,60594,1,141895,
32,83150,32,15299,32,76049,1,13169,4,22100,10,28999,74,1,28999,74,1,43285,552,1,44749,541,1,33852,32,68246,32,
72362,32,7243,32,7391,32,11546,32,85848,123203,7305,-900,1716,549,57,85848,0,1,90434,519,0,1,74433,32,85848,
123203,7305,-900,1716,549,57,85848,0,1,1,85848,123203,7305,-900,1716,549,57,85848,0,1,955506,213312,0,2,270652,
22588,4,1457325,64566,4,20467,1,4,0,141992,32,100788,420,1,1,81663,32,59498,32,20142,32,24588,32,20744,32,25933,
32,24623,32,43053543,10,53384111,14333,10,43574283,26308,10,16000,100,16000,100,962335,18,2780678,6,442008,1,
52538055,3756,18,267929,18,76433006,8868,18,52948122,18,1995836,36,3227919,12,901022,1,166917843,4307,36,284546,
36,158221314,26549,36,74698472,36,333849714,1,254006273,72,2174038,72,2261318,64571,4,207616,8310,4,1293828,28716,
63,0,1,1006041,43623,251,0,1
""".replace("\n", "").split(",")]

# Serialised scripts: CBOR byte strings of flat programs.
V3_OK = bytes.fromhex("450100002499")  # \_ -> (), UPLC 1.0.0
V3_OK_2 = bytes.fromhex("450101002499")  # the same in UPLC 1.1.0
V3_FAIL = bytes.fromhex("4401000061")  # error
V12_OK = bytes.fromhex("4d01000033222220051200120011")  # takes the two or three arguments of V1 and V2

key = bo.key


def h(k):
    return key(k).hash


def address(k):
    return key(k).address


def script_hash(language, script):
    return bo.blake(bytes([language]) + script, 28)


def script_address(hash_):
    return b"\x70" + hash_


def reward(k):
    return b"\xe0" + h(k)


def credential(k):
    return [0, h(k)]


# Test keys by role; keys 0 to 63 have a genesis output.
K10, K11, K13, K14, K15, K16, K17 = 40, 41, 43, 44, 45, 46, 47
DREP, DREP_NEW = 50, 51
POOL, POOL_NEW = 52, 53
COLD, COLD_2, HOT, HOT_NEW = 54, 55, 56, 57
POLICY, SIGNER, BYRON, NATIVE, MEMBER = 58, 59, 60, 61, 62

NATIVE_SCRIPT = [0, h(NATIVE)]
NATIVE_HASH = script_hash(0, bo.enc(NATIVE_SCRIPT))
POLICY_SCRIPT = [0, h(POLICY)]
POLICY_HASH = script_hash(0, bo.enc(POLICY_SCRIPT))
# Every form of a native script, for the witness set.
TIMELOCK = [1, [[0, h(POLICY)], [2, [[4, 1], [5, FAR]]], [3, 1, [[0, h(SIGNER)], [0, h(NATIVE)]]]]]
TIMELOCK_HASH = script_hash(0, bo.enc(TIMELOCK))

PLUTUS_DATA = TAG(121, [42, b"marrow", [1, 2, 3], {1: b"one", 2: 2**70}, TAG(102, [7, []])])
INLINE_DATA = TAG(122, [-1, b"\x00" * 40])
ANCHOR = ["https://example.invalid/anchor.json", bytes(range(32))]


def byron_address(k):
    """(address bytes, chain code, attribute bytes) of a Byron key address of test key k."""
    chaincode = bo.blake(b"chain code", 32)
    attributes = {2: bo.enc(bo.MAGIC)}
    root = bo.blake(__import__("hashlib").sha3_256(bo.enc([0, [0, key(k).vkey + chaincode], attributes])).digest(),
                    28)
    payload = bo.enc([root, attributes, 0])
    import zlib
    return bo.enc([TAG(24, payload), zlib.crc32(payload)]), chaincode, bo.enc(attributes)


BYRON_ADDRESS, BYRON_CHAINCODE, BYRON_ATTRIBUTES = byron_address(BYRON)


class Tx:
    """A transaction: its body and witness fields as Python values, the keys that sign it and its
    auxiliary data. `build` computes the auxiliary data hash, the script data hash and the
    signatures over the final bytes."""

    def __init__(self, body, signers, witnesses=None, auxiliary=None, valid=True, languages=(), bootstraps=()):
        self.body, self.signers = body, signers
        self.witnesses, self.auxiliary = witnesses or {}, auxiliary
        self.valid, self.languages, self.bootstraps = valid, languages, bootstraps

    def build(self, part=None, path=(), form=None, views=b""):
        aux = None if self.auxiliary is None else bo.enc(self.auxiliary)
        if part == "aux":
            aux = bo.rewrite(aux, path, form)
        body = dict(self.body)
        if aux is not None:
            body[7] = bo.blake(aux)
        witnesses = dict(self.witnesses)
        holders = {}  # placeholder signature: the key that signs
        if self.signers:
            entries = []
            for i, k in enumerate(self.signers):
                holders[bytes([0xEE, i]) * 32] = k
                entries.append([key(k).vkey, bytes([0xEE, i]) * 32])
            witnesses[0] = TAG(258, entries)
        if self.bootstraps:
            entries = []
            for i, k in enumerate(self.bootstraps):
                holders[bytes([0xEF, i]) * 32] = k
                entries.append([key(k).vkey, bytes([0xEF, i]) * 32, BYRON_CHAINCODE, BYRON_ATTRIBUTES])
            witnesses[2] = TAG(258, entries)
        wit = bo.enc(dict(sorted(witnesses.items())))
        if part == "wit":
            wit = bo.rewrite(wit, path, form)
        if self.languages:
            body[11] = bo.blake(field(wit, 5) + field(wit, 4) + views(self.languages))
        data = bo.enc(dict(sorted(body.items())))
        if part == "body":
            data = bo.rewrite(data, path, form)
        wit = signed(wit, holders, data)
        return b"\x84" + data + wit + (b"\xf5" if self.valid else b"\xf4") + (b"\xf6" if aux is None else aux)


def field(witnesses, number):
    """The bytes of the value of `number` in a witness set, or nothing."""
    tree = bo.parse_cbor(witnesses)
    if tree.major != 5:
        return b""
    for k, v in zip(tree.items[::2], tree.items[1::2]):
        if k.major == 0 and k.value == number:
            return bo.serialize(v)
    return b""


def signed(witnesses, holders, body):
    """The witness set with each placeholder signature replaced by the signature over `body`."""
    if not holders:
        return witnesses
    tree = bo.parse_cbor(witnesses)
    message = bo.blake(body)
    open_items = [tree]
    while open_items:
        item = open_items.pop()
        if item.major == 2 and (content := item.content()) in holders:
            signature = key(holders[content]).sign(message)
            if item.width is None:
                at, chunks = 0, []
                for width, chunk in item.value:
                    chunks.append((width, signature[at:at + len(chunk)]))
                    at += len(chunk)
                item.value = chunks
            else:
                item.value = signature
        elif item.items is not None:
            open_items.extend(item.items)
    return bo.serialize(tree)


def alonzo_models(alonzo):
    """The `costModels` of the Alonzo genesis of the lab: those of the file, with 185 values for
    PlutusV2, the model that cardano-node 10 makes of 175 on a chain that starts in Conway (the
    ten added builtins at `maxBound`). cardano-node 11.2.4 takes them from `extraConfig`."""
    models = json.loads(Path(alonzo).read_bytes())["costModels"]
    v2 = models["PlutusV2"]
    v2 = v2 if isinstance(v2, list) else [v2[name] for name in sorted(v2)]
    return {"PlutusV1": models["PlutusV1"], "PlutusV2": [*v2, *[2**63 - 1] * 10]}


def language_views(models):
    v1 = models["PlutusV1"]
    v1 = v1 if isinstance(v1, list) else [v1[name] for name in sorted(v1)]
    v2 = models["PlutusV2"]

    def views(languages):
        entries = []
        for language in languages:
            if language == 1:  # the key and the value of PlutusV1 are doubly encoded
                value = b"\x9f" + b"".join(map(bo.enc, v1)) + b"\xff"
                entries.append((bo.enc(bo.enc(0)), bo.enc(value)))
            else:
                entries.append((bo.enc(language - 1), bo.enc(v2 if language == 2 else V3_MODEL)))
        entries.sort(key=lambda pair: (len(pair[0]), pair[0]))
        return bo.head(5, len(entries)) + b"".join(k + v for k, v in entries)

    return views


# The setup --------------------------------------------------------------------------------------

def outputs_of(tx_bytes):
    return bo.blake(bo.split_tx(tx_bytes)[0])


def setup(protocol, views):
    """The setup transactions and the outputs and actions that the bases use."""
    datum = bo.blake(bo.enc(PLUTUS_DATA))
    funds = bo.FUNDS
    s1_outputs = [
        [script_address(script_hash(3, V3_OK)), 10 * ADA, datum],
        {0: script_address(script_hash(3, V3_OK)), 1: 10 * ADA, 2: [1, TAG(24, bo.enc(INLINE_DATA))]},
        {0: address(1), 1: 10 * ADA, 3: TAG(24, bo.enc([3, V3_OK]))},
        [BYRON_ADDRESS, 20 * ADA],
        [script_address(NATIVE_HASH), 10 * ADA],
        [script_address(script_hash(3, V3_FAIL)), 10 * ADA, datum],
    ]
    spent = sum(o[1] for o in s1_outputs)
    s1 = Tx({0: TAG(258, [list(bo.genesis_input(0))]),
             1: [*s1_outputs, [address(0), funds - spent - FEE]], 2: FEE}, [0]).build(views=views)
    pool = [h(POOL), bo.blake(b"vrf", 32), 0, 0, TAG(30, [1, 10]), reward(K10), TAG(258, [h(K10)]), [], None]
    certificates = [
        [0, credential(K10)], [0, credential(K11)], [0, [1, NATIVE_HASH]], [3, *pool],
        [2, credential(K10), h(POOL)], [9, credential(K10), [2]], [9, credential(K11), [3]],
        [16, credential(DREP), 2 * ADA, None], [14, credential(COLD), credential(HOT)],
    ]
    s2 = Tx({0: TAG(258, [list(bo.genesis_input(1))]), 1: [[address(1), funds - 2 * ADA - FEE]], 2: FEE,
             4: TAG(258, certificates)}, [1, K10, K11, POOL, DREP, COLD]).build(views=views)
    info = [1_000 * ADA, reward(K10), [6], ANCHOR]
    other = [1_000 * ADA, reward(K10), [6], [ANCHOR[0] + "?2", ANCHOR[1]]]
    s3 = Tx({0: TAG(258, [list(bo.genesis_input(2))]), 1: [[address(2), funds - 2_000 * ADA - FEE]], 2: FEE,
             20: TAG(258, [info, other])}, [2]).build(views=views)
    ids = {"s1": outputs_of(s1), "s3": outputs_of(s3)}
    blocks = [{"name": f"setup-{i}", "tx": tx.hex()} for i, tx in enumerate((s1, s2, s3), 1)]
    return blocks, ids


# The bases ---------------------------------------------------------------------------------------

def body_basics(ids, protocol):
    funds = bo.FUNDS
    datum = bo.blake(bo.enc(PLUTUS_DATA))
    outputs = [
        [address(1), 5 * ADA],
        [address(1), 5 * ADA, datum],
        {0: address(1), 1: [5 * ADA, {POLICY_HASH: {b"tok": 100}}]},
        {0: address(1), 1: 5 * ADA, 2: [0, datum]},
        {0: address(1), 1: 5 * ADA, 2: [1, TAG(24, bo.enc(INLINE_DATA))]},
        {0: address(1), 1: 10 * ADA, 3: TAG(24, bo.enc([3, V3_OK]))},
        {0: address(1), 1: 10 * ADA, 3: TAG(24, bo.enc([0, NATIVE_SCRIPT]))},
    ]
    donation = ADA
    spent = sum(o[1] if isinstance(o, list) else (o[1][0] if isinstance(o[1], list) else o[1]) for o in outputs)
    change = 2 * funds - spent - FEE - donation
    body = {
        0: TAG(258, [list(bo.genesis_input(3)), list(bo.genesis_input(4))]),
        1: [*outputs, {0: address(3), 1: change}], 2: FEE, 3: FAR, 8: 0,
        9: {POLICY_HASH: {b"tok": 100}}, 14: TAG(258, [h(SIGNER)]), 15: 0, 21: 0, 22: donation,
    }
    metadata = {1: "text", 2: [1, -2, b"\x00\xff", {}], 3: {"a": 2**32, b"b": -2**40}}
    auxiliary = TAG(259, {0: metadata, 1: [TIMELOCK], 2: [V12_OK], 3: [V12_OK], 4: [V3_OK]})
    return Tx(body, [3, 4, SIGNER, POLICY], {1: TAG(258, [POLICY_SCRIPT])}, auxiliary)


def certificates(ids, protocol):
    funds = bo.FUNDS
    metadata = [ANCHOR[0], ANCHOR[1]]
    relays = [[0, 3001, b"\x7f\x00\x00\x01", None], [1, None, "relay.example.invalid"], [2, "srv.example.invalid"]]
    pool = [h(POOL_NEW), bo.blake(b"vrf 2", 32), 5 * ADA, 0, TAG(30, [1, 3]), reward(K10),
            TAG(258, [h(K10), h(K11)]), relays, metadata]
    certs = [
        [0, credential(K13)], [1, credential(K13)], [2, credential(K10), h(POOL)], [3, *pool],
        [4, h(POOL), 5], [7, credential(K14), 0], [8, credential(K14), 0], [9, credential(K10), [0, h(DREP)]],
        [10, credential(K11), h(POOL), [3]], [11, credential(K15), h(POOL), 0], [12, credential(K16), [2], 0],
        [13, credential(K17), h(POOL), [2], 0], [14, credential(COLD), credential(HOT_NEW)],
        [15, credential(COLD_2), ANCHOR], [16, credential(DREP_NEW), 2 * ADA, ANCHOR],
        [18, credential(DREP_NEW), None], [17, credential(DREP_NEW), 2 * ADA], [2, [1, NATIVE_HASH], h(POOL)],
    ]
    signers = [5, K10, K11, K13, K14, K15, K16, K17, POOL, POOL_NEW, COLD, COLD_2, DREP_NEW, NATIVE]
    body = {
        0: TAG(258, [list(bo.genesis_input(5))]), 1: [[address(5), funds - FEE]], 2: FEE,
        4: TAG(258, certs), 5: {reward(K10): 0, b"\xf0" + NATIVE_HASH: 0},
    }
    return Tx(body, signers, {1: TAG(258, [NATIVE_SCRIPT])})


def proposals(protocol):
    ratio = TAG(30, [1, 2])
    update = {
        0: 45, 1: 156253, 2: 180224, 3: 16384, 4: 1100, 5: 0, 6: 1, 7: 18, 8: 100, 9: ratio,
        10: TAG(30, [1, 100000]), 11: TAG(30, [1, 1000000]), 16: 0, 17: 4310, 18: {0: [1, 2, 3], 2: [4, -5]},
        19: [TAG(30, [577, 10000]), TAG(30, [721, 10000000])], 20: [16_000_000, 10_000_000_000],
        21: [80_000_000, 40_000_000_000], 22: 5000, 23: 150, 24: 3, 25: [ratio] * 5, 26: [ratio] * 10,
        27: 3, 28: 146, 29: 6, 30: 1_000 * ADA, 31: 2 * ADA, 32: 20, 33: TAG(30, [15, 1]),
    }
    actions = [[0, None, update, None], [1, None, [protocol + 1, 0]], [6]]
    if protocol >= 10:
        actions += [
            [2, {reward(K10): ADA}, None], [3, None],
            [4, None, TAG(258, [credential(COLD)]), {tuple(credential(MEMBER)): 200}, TAG(30, [2, 3])],
            [5, None, [ANCHOR, None]],
        ]
    return [[1_000 * ADA, reward(K10), action, ANCHOR] for action in actions]


def governance(ids, protocol):
    funds = bo.FUNDS
    first, second = (ids["s3"], 0), (ids["s3"], 1)
    votes = {
        (2, h(DREP)): {tuple(first): [1, ANCHOR], tuple(second): [2, None]},
        (0, h(HOT)): {tuple(first): [0, None]},
        (4, h(POOL)): {tuple(first): [2, None]},
    }
    if protocol < 10:
        votes = {(2, h(DREP)): {tuple(first): [1, ANCHOR], tuple(second): [2, None]},
                 (4, h(POOL)): {tuple(first): [2, None]}}
    offered = proposals(protocol)
    body = {
        0: TAG(258, [list(bo.genesis_input(6))]),
        1: [[address(6), funds - len(offered) * 1_000 * ADA - FEE]], 2: FEE, 19: votes, 20: TAG(258, offered),
    }
    signers = [6, DREP, POOL] + ([HOT] if protocol >= 10 else [])
    return Tx(body, signers)


def plutus(ids, protocol, funding, collateral, as_map):
    """Spends a script output with a datum hash and one with an inline datum through a reference
    script, mints and registers with a witness script, with collateral return."""
    funds = bo.FUNDS
    spends = sorted([(ids["s1"], 0), (ids["s1"], 1), bo.genesis_input(funding)])
    policy = script_hash(3, V3_OK_2)
    redeemers = [
        (0, spends.index((ids["s1"], 0)), 0), (0, spends.index((ids["s1"], 1)), [1]), (1, 0, TAG(121, [])),
        (2, 0, {0: 1}),
    ]
    redeemers.sort(key=lambda r: (r[0], r[1]))
    if as_map:
        field5 = {(purpose, index): [data, UNITS] for purpose, index, data in redeemers}
    else:
        field5 = [[purpose, index, data, UNITS] for purpose, index, data in redeemers]
    body = {
        0: TAG(258, [list(i) for i in spends]),
        1: [{0: address(funding), 1: funds - FEE + 5 * ADA}, {0: address(funding), 1: [15 * ADA,
                                                                                    {policy: {b"nft": 1}}]}],
        2: FEE, 4: TAG(258, [[7, [1, policy], 0]]), 9: {policy: {b"nft": 1}},
        13: TAG(258, [list(bo.genesis_input(collateral))]), 14: TAG(258, [h(SIGNER)]), 15: 0,
        16: {0: address(collateral), 1: funds - 10 * ADA}, 17: 10 * ADA,
        18: TAG(258, [[ids["s1"], 2]]),
    }
    witnesses = {4: TAG(258, [PLUTUS_DATA]), 5: field5, 7: TAG(258, [V3_OK_2])}
    return Tx(body, [funding, collateral, SIGNER], witnesses, languages=(3,))


def bootstrap(ids, protocol):
    funds = bo.FUNDS
    body = {
        0: TAG(258, [[ids["s1"], 3], [ids["s1"], 4], list(bo.genesis_input(11))]),
        1: [[address(11), funds + 30 * ADA - FEE]], 2: FEE,
    }
    return Tx(body, [11, NATIVE], {1: TAG(258, [NATIVE_SCRIPT])}, bootstraps=[BYRON])


def legacy_scripts(ids, protocol):
    """Mints with a PlutusV1 and a PlutusV2 witness script and list redeemers."""
    funds = bo.FUNDS
    one, two = script_hash(1, V12_OK), script_hash(2, V12_OK)
    mint = {one: {b"a": 1}, two: {b"b": 1}}
    order = sorted(mint)
    body = {
        0: TAG(258, [list(bo.genesis_input(12))]),
        1: [[address(12), funds - FEE - 10 * ADA], [address(12), [10 * ADA, mint]]], 2: FEE, 9: mint,
        13: TAG(258, [list(bo.genesis_input(13))]),
    }
    witnesses = {3: TAG(258, [V12_OK]), 5: [[1, order.index(one), 0, UNITS], [1, order.index(two), 0, UNITS]],
                 6: TAG(258, [V12_OK])}
    return Tx(body, [12, 13], witnesses, languages=(1, 2))


def failing_spend(ids, protocol):
    """A spend whose script fails: its collateral pays."""
    funds = bo.FUNDS
    body = {
        0: TAG(258, sorted([[ids["s1"], 5], list(bo.genesis_input(16))])),
        1: [[address(16), funds + 10 * ADA - FEE]], 2: FEE,
        13: TAG(258, [list(bo.genesis_input(17))]), 16: {0: address(17), 1: funds - 10 * ADA}, 17: 10 * ADA,
    }
    spends = sorted([(ids["s1"], 5), bo.genesis_input(16)])
    witnesses = {4: TAG(258, [PLUTUS_DATA]), 5: {(0, spends.index((ids["s1"], 5))): [0, UNITS]},
                 7: TAG(258, [V3_FAIL])}
    return Tx(body, [16, 17], witnesses, valid=False, languages=(3,))


def payment(source, auxiliary=None):
    body = {0: TAG(258, [list(bo.genesis_input(source))]), 1: [[address(source), bo.FUNDS - FEE]], 2: FEE}
    return Tx(body, [source], auxiliary=auxiliary)


def bases(ids, protocol):
    out = {
        "body": body_basics(ids, protocol),
        "certs": certificates(ids, protocol),
        "gov": governance(ids, protocol),
        "plutus-map": plutus(ids, protocol, 7, 8, True),
        "plutus-list": plutus(ids, protocol, 9, 10, False),
        "boot": bootstrap(ids, protocol),
        "v1v2": legacy_scripts(ids, protocol),
        "fail": failing_spend(ids, protocol),
    }
    return out


def block_of(ids, protocol):
    """Several transactions in one block: metadata in the map and in the array form, one that
    fails phase 2 and one plain payment."""
    return [
        payment(14, {1: "a", 2: 3}),
        payment(15, [{5: b"\x01"}, [NATIVE_SCRIPT, [4, 5]]]),
        failing_spend(ids, protocol),
        payment(18),
    ]


# The forms ----------------------------------------------------------------------------------------

def forms_of(node, parent):
    """The forms of one item: see `block_offer.rewrite`."""
    major = node.major
    out = []
    if major in (0, 1):
        out += [f"w{w}" for w in (1, 2, 4, 8) if w > node.width and node.value < 1 << 8 * w]
        out += ["bignum", "bignum0", "bignumc"]
    elif major in (2, 3):
        size = len(node.content())
        out += [f"w{w}" for w in (1, 2, 4, 8) if node.width is not None and w > node.width and size < 1 << 8 * w]
        if node.width is not None:
            out.append("indef")
        if size >= 2 and node.width is not None:
            out.append("chunks")
        out.append("trail")
        out.append("long")
        if size:
            out.append("short")
    elif major in (4, 5):
        count = len(node.items) // (2 if major == 5 else 1)
        out += [f"w{w}" for w in (1, 2, 4, 8) if node.width is not None and w > node.width and count < 1 << 8 * w]
        if node.width is not None:
            out.append("indef")
        if count:
            out.append("empty")
        if count >= 2:
            out.append("swap")
        out.append("extra")
        if parent is None or not (parent.major == 6 and parent.value == 258):
            out.append("tag:258")
    elif major == 6:
        out += [f"w{w}" for w in (1, 2, 4, 8) if w > node.width and node.value < 1 << 8 * w]
        if node.value in (24, 30, 258):
            out.append("untag")
        if node.value == 30:
            out += ["negate", "scale:1", "scale:64", "scale:200"]
    return out


def positions(tree, path=(), parent=None, depth=None):
    """(path, form) of every form of every item of `tree`, into the CBOR of tag 24 byte strings;
    "dup" repeats a map entry or the first element of an array."""
    for form in forms_of(tree, parent):
        yield list(path), form
    if tree.items is None or (depth is not None and len(path) >= depth):
        return
    for i, child in enumerate(tree.items):
        if (tree.major == 5 and i % 2 == 0) or (tree.major == 4 and i == 0):
            yield [*path, i], "dup"
        yield from positions(child, (*path, i), tree, depth)
    if tree.major == 6 and tree.value == 24 and tree.items[0].major == 2:
        for inner_path, form in positions(bo.parse_cbor(tree.items[0].content()), (), None, depth):
            yield [*path, 0, "cbor", *inner_path], form


def name_of(base, part, path, form):
    return f"{base}/{part}/{'.'.join(map(str, path))}:{form}"


# The cases --------------------------------------------------------------------------------------

def transaction_cases(base, tx, views, wanted):
    canonical = tx.build(views=views)
    yield {"name": base, "tx": canonical.hex()}
    parts = dict(zip(("body", "wit", "aux"), (bo.items(canonical)[0], bo.items(canonical)[1], bo.items(canonical)[3])))
    if tx.auxiliary is None:
        del parts["aux"]
    for part, data in parts.items():
        for path, form in positions(bo.parse_cbor(data)):
            name = name_of(base, part, path, form)
            if (wanted and not wanted.search(name)) or (form in ("trail", "long", "short") and "cbor" in path):
                continue
            try:
                changed = tx.build(part, path, form, views)
            except ValueError:
                continue
            if changed != canonical:
                yield {"name": name, "tx": changed.hex()}


def segment_cases(txs, views, wanted):
    """The block of several transactions with another encoding of its segments, its array, its
    wrapper or its header."""
    built = [tx.build(views=views) for tx in txs]
    segments = bo.segments(built)
    hexes = [s.hex() for s in segments]
    yield {"name": "multi", "segments": hexes}
    for index, part in enumerate(("bodies", "witnesses", "auxiliary", "invalid")):
        tree = bo.parse_cbor(segments[index])
        depth = 1 if part in ("bodies", "witnesses", "auxiliary") else None
        for path, form in positions(tree, depth=depth):
            # The items inside one transaction are in the cases of its base.
            if part in ("bodies", "witnesses") and path and form != "dup":
                continue
            if part == "auxiliary" and len(path) == 1 and path[0] % 2 == 1 and form != "dup":
                continue
            # This list has no repeated index.
            if part == "invalid" and form == "dup":
                continue
            name = name_of("multi", part, path, form)
            if form in ("trail", "long", "short") or (wanted and not wanted.search(name)):
                continue
            try:
                changed = list(segments)
                changed[index] = bo.rewrite(segments[index], path, form)
            except ValueError:
                continue
            yield {"name": name, "segments": [s.hex() for s in changed]}
        for trailing in ("00", "ff", "80"):
            name = f"multi/{part}/:trail{trailing}"
            if not wanted or wanted.search(name):
                changed = list(hexes)
                changed[index] += trailing
                yield {"name": name, "segments": changed}
    forms = [{"array": "indefinite"}, {"array": "w1"}, {"era_array": "indefinite"}, {"era": "w1"}, {"era": "w2"},
             {"trailing": "00"}]
    for form in forms:
        name = "multi/block/:" + "-".join(f"{k}-{v}" for k, v in form.items())
        if not wanted or wanted.search(name):
            yield {"name": name, "segments": hexes, "forms": form}


# The header body: [number, slot, previous, issuer, VRF key, [output, proof], size, body hash,
# [hot key, counter, KES period, signature], [major, minor]]. The slot and the block number of a
# lab chain need up to four bytes, the counter, the period and the version one.
HEADER_INTEGERS = {(0,): ("w4", "w8"), (1,): ("w4", "w8"), (6,): ("w4", "w8"),
                   (8, 1): ("w1", "w2", "w4", "w8"), (8, 2): ("w1", "w2", "w4", "w8"),
                   (9, 0): ("w1", "w2", "w4", "w8"), (9, 1): ("w1", "w2", "w4", "w8")}
HEADER_STRINGS = [(2,), (3,), (4,), (5, 0), (5, 1), (7,), (8, 0), (8, 3)]
HEADER_ARRAYS = [(), (5,), (8,), (9,)]


def header_positions():
    for path, widths in HEADER_INTEGERS.items():
        for form in (*widths, "bignum", "bignum0", "bignumc"):
            yield list(path), form
    for path in HEADER_STRINGS:
        for form in ("w2", "w4", "w8", "indef", "chunks", "trail", "long", "short"):
            yield list(path), form
    for path in HEADER_ARRAYS:
        for form in ("w1", "w2", "w4", "w8", "indef", "extra", "tag:258"):
            yield list(path), form


def header_cases(views, wanted):
    """The header body with another encoding: signed as it stands ("body"), and changed after it
    was signed ("after"). The reference checks the KES signature of a header over its own
    serialisation of the decoded body."""
    tx = payment(19).build(views=views)
    for path, form in header_positions():
        name = name_of("header", "body", path, form)
        if not wanted or wanted.search(name):
            yield {"name": name, "tx": tx.hex(), "header": [[path, form]]}
        name = name_of("header", "after", path, form)
        if not wanted or wanted.search(name):
            yield {"name": name, "tx": tx.hex(), "forms": {"header_outer": [[[0, *path], form]]}}
    for path, forms in (([], ("indef", "w1", "w2", "w4", "w8", "extra", "tag:258")),
                        ([1], ("chunks", "indef", "w4", "w8"))):
        for form in forms:
            name = name_of("header", "outer", path, form)
            if not wanted or wanted.search(name):
                yield {"name": name, "tx": tx.hex(), "forms": {"header_outer": [[path, form]]}}


# A protocol minor version has any size in cardano-node 10 and 32 bits in 11.2.4.
MINORS = (1, 2**32 - 1, 2**32, 2**64 - 1, 2**64, 2**70)


def version_cases(base, views, protocol, wanted):
    """Large minor versions: in a hard fork proposal of the major in force and in the header."""
    for minor in MINORS:
        name = f"gov/minor/{minor}:canonical"
        if not wanted or wanted.search(name):
            tx = base.build("body", [9, 0, 1, 2, 2], "raw:" + bo.enc([protocol, minor]).hex(), views)
            yield {"name": name, "tx": tx.hex()}
        name = f"header/minor/{minor}:canonical"
        if not wanted or wanted.search(name):
            yield {"name": name, "tx": payment(19).build(views=views).hex(),
                   "header": [[[9, 1], "raw:" + bo.enc(minor).hex()]]}


def cases(protocol, alonzo, only=None):
    models = alonzo_models(alonzo)
    views = language_views(models)
    blocks, ids = setup(protocol, views)
    wanted = re.compile(only) if only else None
    out = []
    for base, tx in bases(ids, protocol).items():
        out.extend(transaction_cases(base, tx, views, wanted))
    out.extend(segment_cases(block_of(ids, protocol), views, wanted))
    out.extend(header_cases(views, wanted))
    out.extend(version_cases(bases(ids, protocol)["gov"], views, protocol, wanted))
    params = {
        "alonzo": {"costModels": models},
        "release": {"11.2.4": {"alonzo": {"extraConfig": {"costModels": {"PlutusV2": models["PlutusV2"]}}}}},
        "conway": {"plutusV3CostModel": V3_MODEL,
                   "committee": {"members": {f"keyHash-{h(COLD).hex()}": 100000,
                                             f"keyHash-{h(COLD_2).hex()}": 100000},
                                 "threshold": 0.5}},
    }
    return {"protocol": protocol, "params": params, "setup": blocks, "cases": out}


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--protocol", type=int, default=10, choices=(9, 10, 11))
    parser.add_argument("--only", help="only the cases whose names match this pattern (the bases always)")
    cache = Path(os.environ.get("MARROW_CACHE") or Path.home() / ".cache/marrow/m0")
    parser.add_argument("--alonzo", type=Path,
                        default=cache / "profiles/vector-testnet/genesis/shelley/genesis.alonzo.json")
    args = parser.parse_args()
    json.dump(cases(args.protocol, args.alonzo, args.only), sys.stdout)


if __name__ == "__main__":
    main()
