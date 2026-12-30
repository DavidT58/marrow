"""Tests of peer_oracle.py and of modern.py's use of it: python3 -m unittest discover -s tools/clients

The captured bytes come from a private loopback devnet without keys, 2026-12-30: Shelley genesis
staking and Conway genesis DReps, the ledger at its origin in Conway. NES_PD, POOL_STATE,
NODE10_BIG and DREP_STATES are answers of cardano-node 10.5.3 (nesPd of DebugNewEpochState,
GetPoolState, [34], GetDRepState); NODE11_* are the version 23 answers of cardano-node 11.2.4 to
the same genesis. Network magic 764824073. Pool stake in units of 1,000 ADA, 114 in all:
  P1 40: IPv4, DNS and IPv6 relays    P5 10: no relay
  P2 20: two SRV names, IPv4+IPv6     P6  4: only addresses without a port
  P3 20: IPv6, IPv4 without a port    P7  6: DNS, IPv4 with port 0
  P4 10: an SRV name only             P8  4: DNS
P2 and P3 tie, and P3 has the lower pool id. The big ledger peers of node 11 are P1, P3, P2, P4
and P7: the pools before P7 hold exactly 90% of the 100 listed units. Node 10 lists no SRV names,
so it has no P4: its P1, P3, P2 and P7 hold 4/9, 2/9, 2/9 and 1/15 of 90 units.
DReps: a key DRep without delegators, a key DRep with one, a script DRep with two accounts and
one script credential that only a genesis can give (it comes first in the set).
"""
import hashlib
import json
import unittest
from fractions import Fraction
from pathlib import Path

import modern
import peer_oracle

n2c, utxo = modern.n2c, modern.utxo
CONWAY = modern.CONWAY
ROOT = Path(__file__).resolve().parents[2]
MAGIC = 764824073
GENESIS = {"maxLovelaceSupply": 10**16, "protocolParams": {"poolDeposit": 0}, "networkMagic": MAGIC}

NES_PD = bytes.fromhex(
    "82a8581c1111111111111111111111111111111111111111111111111111111183d81e821418391b00000009502f"
    "900058206e9576c5a3cba4f74da54f06cf8809bbb9b91d90b6bda104ed7853098c4e4a55581c4444444444444444"
    "444444444444444444444444444444444444444483d81e820518391b00000002540be4005820ac95659c1b2b04fe"
    "3d23828aa4ec66d7942c6118490c2d05b208a291f2c934cf581c5555555555555555555555555555555555555555"
    "555555555555555583d81e820518391b00000002540be4005820b8a2f648267c9cf356681e2f6ca787adf46d7ca0"
    "129a0c6028d79d05e5495a24581c6666666666666666666666666666666666666666666666666666666683d81e82"
    "0218391aee6b28005820c642731eb52da85e4daa269b730d63f209dfd5857bfc024e835e4ea08bae4821581c7777"
    "777777777777777777777777777777777777777777777777777783d81e8201131b0000000165a0bc005820fc8f6c"
    "f7d7df25a0dace099c1a6c351dcce16dee566399a7627a08b0a09d1ff5581c888888888888888888888888888888"
    "8888888888888888888888888883d81e820218391aee6b2800582059ca58d536c3d0fe226ae976afb7376113938d"
    "fd68d193e68b4e5d60c08679c5581caaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa83d81e"
    "820a18391b00000004a817c800582082e333561cf4446d0cc7c8d1833a88877f0953d196079be1bd938234972d2a"
    "08581cbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb83d81e820a18391b00000004a817c8"
    "00582066767ef91620054d2614b0b5145fb8c17db677049d2eadbd34e6bdea757936981b0000001a8aedf400"
)
POOL_STATE = bytes.fromhex(
    "84a8581c1111111111111111111111111111111111111111111111111111111189581c1111111111111111111111"
    "111111111111111111111111111111111158206e9576c5a3cba4f74da54f06cf8809bbb9b91d90b6bda104ed7853"
    "098c4e4a55001a1443fd00d81e820001581de041de71012b4c201169d10405f4e0d6c7f94f0fc35289efe7e90cb5"
    "46d9010280838400190bb94401020304f68301190bba7172656c61792e6578616d706c652e636f6d8400191770f6"
    "50b80d01204433221188776655ccbbaa99f6581c4444444444444444444444444444444444444444444444444444"
    "444489581c444444444444444444444444444444444444444444444444444444445820ac95659c1b2b04fe3d2382"
    "8aa4ec66d7942c6118490c2d05b208a291f2c934cf001a1443fd00d81e820001581de0c8e9e5689ac1be9be6e578"
    "d0cdcf0f6a7f2dd4faa2a71a545c8d399ed9010280818202715f6f6e6c792e6578616d706c652e636f6df6581c55"
    "55555555555555555555555555555555555555555555555555555589581c55555555555555555555555555555555"
    "5555555555555555555555555820b8a2f648267c9cf356681e2f6ca787adf46d7ca0129a0c6028d79d05e5495a24"
    "001a1443fd00d81e820001581de03752deb823effbd5d19de043354abf5359b18706a20069b798ced39cd9010280"
    "80f6581c6666666666666666666666666666666666666666666666666666666689581c6666666666666666666666"
    "66666666666666666666666666666666665820c642731eb52da85e4daa269b730d63f209dfd5857bfc024e835e4e"
    "a08bae4821001a1443fd00d81e820001581de00077bb7d45dacec240afefb5f78e9d1f3615d2f12e1fcc55634417"
    "37d9010280828400f64408080808f68400f6f65000000000000000000000000008000000f6581c77777777777777"
    "77777777777777777777777777777777777777777789581c77777777777777777777777777777777777777777777"
    "7777777777775820fc8f6cf7d7df25a0dace099c1a6c351dcce16dee566399a7627a08b0a09d1ff5001a1443fd00"
    "d81e820001581de0305509bf86283e5edfff16c8cad4aee8622f0a222b36e3d73206e70ad901028082830118506d"
    "642e6578616d706c652e636f6d840000440a0000fff6f6581c888888888888888888888888888888888888888888"
    "8888888888888889581c88888888888888888888888888888888888888888888888888888888582059ca58d536c3"
    "d0fe226ae976afb7376113938dfd68d193e68b4e5d60c08679c5001a1443fd00d81e820001581de0756fbe8fdbfe"
    "c2169ecf787bf4edbf328e97a28d4867a518e6d71691d901028081830101706c6173742e6578616d706c652e636f"
    "6df6581caaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa89581caaaaaaaaaaaaaaaaaaaaaa"
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa582082e333561cf4446d0cc7c8d1833a88877f0953d196079be1bd9382"
    "34972d2a08001a1443fd00d81e820001581de0345b707db2f897de0fbbe19e1db55a53e9ed0687d95edfc1631df0"
    "37d901028082840019fffff650000080fe0000000000000000010000008400f64409090909f6f6581cbbbbbbbbbb"
    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb89581cbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
    "bbbbbbbbbbbbbbbb582066767ef91620054d2614b0b5145fb8c17db677049d2eadbd34e6bdea75793698001a1443"
    "fd00d81e820001581de0c1f59f4f0961e00b9f08269d477982cebb63f48b079b15ef152ea245d901028083820273"
    "5f72656c6179732e6578616d706c652e636f6d8301f66f7372762e6578616d706c652e636f6d8400190bbb440506"
    "070850b80d0120000000000000000002000000f6a0a0a0"
)
NODE10_BIG = bytes.fromhex(
    "82018281009f82820409828204099f8301190bb99f01020304ff8300190bba5172656c61792e6578616d706c652e"
    "636f6d83021917709f192001190db81911221933441955661977881999aa19bbccffff82820203828202099f8302"
    "19ffff9f19fe8000000000000001ffff82820809828202099f8301190bbb9f05060708ffff8282182b182d828201"
    "0f9f830018504d642e6578616d706c652e636f6d8301009f0a000018ffffffff"
)
NODE11_ALL = bytes.fromhex(
    "82038381001a2d964a099f82821418399f8301190bb99f01020304ff8300190bba5172656c61792e6578616d706c"
    "652e636f6d83021917709f192001190db81911221933441955661977881999aa19bbccffff82820a18399f830219"
    "ffff9f19fe8000000000000001ffff82820a18399f8203535f72656c6179732e6578616d706c652e636f6d82034f"
    "7372762e6578616d706c652e636f6d8301190bbb9f05060708ffff82820518399f8203515f6f6e6c792e6578616d"
    "706c652e636f6dff828201139f830018504d642e6578616d706c652e636f6d8301009f0a000018ffffff82820218"
    "399f830001506c6173742e6578616d706c652e636f6dffff"
)
NODE11_BIG = bytes.fromhex(
    "82028381001a2d964a099f838202058202059f8301190bb99f01020304ff8300190bba5172656c61792e6578616d"
    "706c652e636f6d83021917709f192001190db81911221933441955661977881999aa19bbccffff83820305820105"
    "9f830219ffff9f19fe8000000000000001ffff838204058201059f8203535f72656c6179732e6578616d706c652e"
    "636f6d82034f7372762e6578616d706c652e636f6d8301190bbb9f05060708ffff8382090a82010a9f8203515f6f"
    "6e6c792e6578616d706c652e636f6dff838218181819820318329f830018504d642e6578616d706c652e636f6d83"
    "01009f0a000018ffffffff"
)
DREP_STATES = bytes.fromhex(
    "a38201581c2bf2b96d13a30f8972b3bb5d26e4f6fa869c63920bf6f17741d1a87d841903e8801a1dcd6500d90102"
    "838201581c425bab442a46b1da57a0ba0955ee3d813a866834151a737cfe2fbe388200581c21edac131d1cfd142e"
    "690f61241b2af78381e37a81b1bdcaaaa9e1df8200581c4083da0fd93e6711172f6ed49bba80bef6cc847c3cf244"
    "8a6c9cf5178200581c4e395a4a47a2f1788d02e60a889299098a93cc6521aa7771fbd506f7841903e8801a1dcd65"
    "00d90102818200581ce17b27883bb715b2af3684be5ffce8a9756d45fc188190b7f8de7abf8200581c706fda3492"
    "04331594a5cefd93fabf63146b61caafe613e6719acc67841903e8801a1dcd6500d9010280"
)
NODE11_DREPS = bytes.fromhex(
    "a38200581c4e395a4a47a2f1788d02e60a889299098a93cc6521aa7771fbd506f7d90102818200581ce17b27883b"
    "b715b2af3684be5ffce8a9756d45fc188190b7f8de7abf8200581c706fda349204331594a5cefd93fabf63146b61"
    "caafe613e6719acc67d90102808201581c2bf2b96d13a30f8972b3bb5d26e4f6fa869c63920bf6f17741d1a87dd9"
    "0102838201581c425bab442a46b1da57a0ba0955ee3d813a866834151a737cfe2fbe388200581c21edac131d1cfd"
    "142e690f61241b2af78381e37a81b1bdcaaaa9e1df8200581c4083da0fd93e6711172f6ed49bba80bef6cc847c3c"
    "f2448a6c9cf517"
)
WANTED = {(0, bytes.fromhex("706fda349204331594a5cefd93fabf63146b61caafe613e6719acc67")),  # no delegator
          (0, bytes.fromhex("4e395a4a47a2f1788d02e60a889299098a93cc6521aa7771fbd506f7")),  # one
          (1, bytes.fromhex("2bf2b96d13a30f8972b3bb5d26e4f6fa869c63920bf6f17741d1a87d")),  # a script DRep
          (0, bytes(28))}  # not registered


def node_10(pool_state=POOL_STATE, own=NODE10_BIG):
    """stock(query) of the captured node 10.5.3: its era queries of the ledger peers."""
    answers = {n2c.encode(n2c.POOL_STATE): pool_state, n2c.encode([0]): b"\x80", n2c.encode([34]): own}
    return answers.__getitem__


class LedgerPeers(unittest.TestCase):
    def test_the_state_of_node_10_gives_the_answers_of_node_11(self):
        for kind, expected in ((0, NODE11_ALL), (1, NODE11_BIG)):
            for node10 in (True, False):  # node 10.1.4 has no [34] to confirm the inputs
                with self.subTest(kind=kind, node10=node10):
                    found = peer_oracle.ledger_peers(node_10(), [None] * 5 + [NES_PD], MAGIC, kind, node10)
                    self.assertEqual(found, (expected, 6))

    def test_another_stock_34_than_the_inputs_give_fails(self):
        address, other = b"\x9f\x01\x02\x03\x04\xff", b"\x9f\x01\x02\x03\x05\xff"
        self.assertIn(address, NODE10_BIG)
        with self.assertRaises(utxo.Bad):
            peer_oracle.ledger_peers(node_10(own=NODE10_BIG.replace(address, other)),
                                     [None] * 5 + [NES_PD], MAGIC, 1, True)

    def test_pending_relays_follow_the_current_ones(self):
        ip = lambda n: peer_oracle.access_point([0, n, bytes([n] * 4), None])
        name, srv = peer_oracle.access_point([1, 5, "x"]), peer_oracle.access_point([2, "s"])
        a, b, c = (bytes([i]) * 28 for i in (1, 2, 3))
        shares = {c: Fraction(1, 5), b: Fraction(3, 10), a: Fraction(1, 2)}
        current = {a: [ip(1), name], b: [srv]}
        pending = {a: [ip(2), ip(2)], b: [name], c: [ip(3), ip(3)]}

        def listed(node10=False):
            return [points for _, points in peer_oracle.listed_pools(shares, current, pending, node10)]

        one, two, three, x, s = ip(1)[1], ip(2)[1], ip(3)[1], name[1], srv[1]
        self.assertEqual(listed(), [[one, x, two, two], [s, x], [three, three]])
        # Node 10: pending first, each side of a pool once, no SRV; a single side keeps repeats.
        self.assertEqual(listed(node10=True), [[two, one, x], [x], [three, three]])

    def test_point_and_magic_give_the_recorded_node_11_replies_of_preprod(self):
        capture = json.loads((ROOT / "fixtures/dingowire/cardano-preprod.json").read_bytes())
        tip = [n2c.encode(capture["tip"]["slot"]), n2c.encode(bytes.fromhex(capture["tip"]["hash"]))]
        recorded = {row["name"]: row["reply"]["blake2b"] for row in capture["wire"]
                    if row["name"].startswith("34.") and row["group"] == "ledger" and row["versions"] == "23"}
        for name, big in (("34.GetLedgerPeerSnapshot/all", False), ("34.GetLedgerPeerSnapshot/big", True)):
            reply = b"\x82\x04\x81" + peer_oracle.node11_snapshot(big, tip, capture["magic"], [])
            self.assertEqual(hashlib.blake2b(reply, digest_size=16).hexdigest(), recorded[name], name)


class DRepDelegations(unittest.TestCase):
    def test_the_drep_states_of_node_10_give_the_answer_of_node_11(self):
        asked = []

        def stock(query):
            asked.append(n2c.decode(query))
            return DREP_STATES

        self.assertEqual(peer_oracle.registered_delegations(stock, WANTED), NODE11_DREPS)
        (tag, credentials), = asked
        self.assertEqual((tag, {tuple(c) for c in credentials}), (25, WANTED))

    def test_a_delegator_set_of_24_has_an_indefinite_length(self):
        drep = (0, b"d" * 28)
        for count, head in ((23, b"\xd9\x01\x02\x97"), (24, b"\xd9\x01\x02\x9f")):
            credentials = [peer_oracle.matrix.Credential((0, bytes([i]) * 28)) for i in range(count)]
            value = peer_oracle.delegations({drep: credentials})
            start = b"\xa1" + n2c.encode(list(drep)) + head
            self.assertEqual(value[:len(start)], start, count)
            self.assertEqual(value.endswith(b"\xff"), count == 24, count)


class ConverterPaths(unittest.TestCase):
    """modern.Converter gives these version 23 answers from node 10 in Conway."""

    def converter(self, release, pool_state=POOL_STATE, delegatees=b"\xa0", drep_states=DREP_STATES):
        accounts = {(0, b"a" * 28): [], (0, b"b" * 28): []}
        epoch_state = [0, [[[], [], [[accounts, {}], {}, {}, []]], 0], 0, 0]
        nes = b"\x87\x00\xa0\xa0" + n2c.encode(epoch_state) + b"\x00" + NES_PD + b"\x00"
        answers = {12: nes, 19: pool_state, 0: b"\x80", 34: NODE10_BIG, 25: drep_states, 28: delegatees}
        asked = []
        converter = modern.Converter(release, CONWAY, GENESIS, None)

        def answer(query):
            def ask(stock_query):
                tag = n2c.decode(stock_query[len(modern.era_query(CONWAY, b"")):])[0]
                asked.append(tag)
                return b"\x81" + answers[tag]

            return converter.answer(n2c.encode([0, [0, [CONWAY, query]]]), ask)

        return converter, answer, asked

    def test_tags_34_and_39_are_derived(self):
        drep = (0, b"d" * 28)
        delegatees = n2c.encode({(0, b"a" * 28): list(drep), (0, b"b" * 28): [2]})
        converter, answer, asked = self.converter("10.5.3", delegatees=delegatees)
        self.assertEqual(answer([34, 1]), (b"\x81" + NODE11_BIG, "derived"))
        self.assertEqual(answer([39, frozenset(WANTED)]), (b"\x81" + NODE11_DREPS, "derived"))
        self.assertNotIn(28, asked)  # registered DReps: their states, not every account
        del asked[:]
        value, how = answer([39, frozenset({drep, (2,)})])  # a predefined DRep: every account
        self.assertEqual((n2c.decode(value)[0], how),
                         ({drep: [[0, b"a" * 28]], (2,): [[0, b"b" * 28]]}, "derived"))
        self.assertNotIn(25, asked)
        self.assertEqual(converter.empty, set())

    def test_empty_derived_answers_are_reported(self):
        no_pools = b"\x84\xa0\xa0\xa0\xa0"
        converter, answer, _ = self.converter("10.1.4", pool_state=no_pools, drep_states=b"\xa0")
        empty = b"\x82\x03\x83\x81\x00" + n2c.encode(MAGIC) + b"\x9f\xff"
        self.assertEqual(answer([34, 0]), (b"\x81" + empty, "derived"))
        self.assertEqual(answer([39, frozenset({(0, bytes(28))})]), (b"\x81\xa0", "derived"))
        self.assertEqual(len(converter.empty), 2)


if __name__ == "__main__":
    unittest.main()
