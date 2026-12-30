"""special.py derives exact Ogmios v7.0.0 answers from the stock node's bytes:
python3 -m unittest discover -s tools/apilab -p test_special.py"""
import copy
import json
from pathlib import Path
import tempfile
import unittest

import special  # first: it puts the lab modules on the path
import epoch
import gov_compare
import n2c
import utxo
import workload
from test_values import Raw, Tag, cbor, h224, write_chunk

ISSUERS = (b"\1" * 32, b"\2" * 32)
NONCE = [1, bytes(32)]
# Stake credentials of the delegators, as the node writes them and as the answers name them.
A, B, C, D = "key:" + "aa" * 28, "script:" + "bb" * 28, "key:" + "cc" * 28, "key:" + "dd" * 28
BUSY, IDLE, RETIRED = "key:" + "11" * 28, "key:" + "22" * 28, "key:" + "33" * 28
SCRIPT = "script:" + "44" * 28
ANCHOR = {"url": "https://drep.example/me.json", "hash": "55" * 32}
KIND = {"key": 0, "script": 1}


def wire(credential):
    kind, _, hashed = credential.partition(":")
    return [KIND[kind], bytes.fromhex(hashed)]


def drep_wire(drep):
    return {"abstain": [2], "noConfidence": [3]}.get(drep) or wire(drep)


def state(expiry, delegators, anchor=None):
    """A DRepState of GetDRepState."""
    link = [] if anchor is None else [[anchor["url"], bytes.fromhex(anchor["hash"])]]
    return [expiry, link, 2_000_000, Tag(258, [wire(name) for name in delegators])]


# C left BUSY for abstain and SCRIPT has no delegator: both keep C in their reverse sets. D
# delegates to noConfidence, which the distribution does not hold, and A to a retired DRep.
STATES = {BUSY: state(40, [A, B, C], ANCHOR), IDLE: state(12, []), SCRIPT: state(9, [C])}
DISTRIBUTION = {BUSY: 10, RETIRED: 99, "abstain": 5}
ACCOUNTS = {A: BUSY, B: BUSY, C: "abstain", D: "noConfidence", "key:" + "ee" * 28: RETIRED}


def stock_of(states=STATES, distribution=DISTRIBUTION, accounts=ACCOUNTS):
    """The decoded stock answers, from the bytes that the node writes."""
    def answer(name, entries):
        return gov_compare.DECODERS[name](n2c.decode(cbor(entries)))

    return {"counters": {"01" * 28: 3},
            "drepState": answer("drepState", {Raw(cbor(wire(name))): value
                                              for name, value in states.items()}),
            "drepDistr": answer("drepDistr", {Raw(cbor(drep_wire(name))): coin
                                              for name, coin in distribution.items()}),
            "accounts": accounts}


def ada(coin):
    return {"ada": {"lovelace": coin}}


def person(credential):
    kind, _, hashed = credential.partition(":")
    return {"from": "verificationKey" if kind == "key" else "script", "credential": hashed}


def registered(drep, expiry, stake, delegators, metadata=None):
    kind, _, hashed = drep.partition(":")
    entry = {"type": "registered", "from": "verificationKey" if kind == "key" else "script",
             "id": hashed, "mandate": {"epoch": expiry}, "deposit": ada(2_000_000),
             "stake": ada(stake), "delegators": [person(name) for name in delegators]}
    return entry | ({"metadata": metadata} if metadata else {})


ABSTAIN = {"type": "abstain", "stake": ada(5), "delegators": [person(C)]}
NO_CONFIDENCE = {"type": "noConfidence", "stake": ada(0), "delegators": []}
EVERY = [registered(BUSY, 40, 10, [A, B], ANCHOR), registered(IDLE, 12, 0, []),
         registered(SCRIPT, 9, 0, [C]), ABSTAIN, NO_CONFIDENCE]


def tpraos_block(number, issuer, counter):
    body = [number, number, bytes(32), issuer, bytes(32), [bytes(64), bytes(80)],
            [bytes(64), bytes(80)], 0, bytes(32), bytes(32), counter, 0, bytes(64), 3, 0]
    return cbor([2, [[body, bytes(448)], [], [], {}]])


def praos_block(number, issuer, counter):
    body = [number, number, bytes(32), issuer, bytes(32), [bytes(64), bytes(80)], 0, bytes(32),
            [bytes(32), counter, 0, bytes(64)], [9, 0]]
    return cbor([7, [[body, bytes(448)], [], [], {}, []]])


class Counters(unittest.TestCase):
    def test_praos_and_tpraos_chain_states(self):
        found = {h224(key): value for key, value in zip(ISSUERS, (4, 0))}
        expected = {key.hex(): value for key, value in found.items()}
        praos = [[1, 100], found, NONCE, NONCE, NONCE, NONCE, NONCE]  # node 10.5.3: 7 fields
        for chain_state in ([0, praos], [0, praos[:5] + [NONCE] + praos[5:]],  # node 11: 8
                            [1, [[1, 100], [[found, NONCE, NONCE], [NONCE, NONCE], NONCE]]]):
            self.assertEqual(special.counters(n2c.decode(cbor(chain_state))), expected)
        for wrong in ([0, praos[:6]], [2, praos]):
            with self.assertRaises(utxo.Bad):
                special.counters(n2c.decode(cbor(wrong)))

    def test_newest_header_of_each_issuer_of_every_era(self):
        first, second = ISSUERS
        both = {h224(first).hex(), h224(second).hex()}
        byron = cbor([1, [[bytes(32)], [], []]])
        blocks = [(byron, 0), (tpraos_block(1, first, 1), 1), (tpraos_block(2, second, 0), 2),
                  (praos_block(3, first, 2), 3), (praos_block(4, first, 2), 4)]
        with tempfile.TemporaryDirectory() as folder:
            write_chunk(Path(folder), 0, blocks[:3])
            write_chunk(Path(folder), 1, blocks[3:])
            self.assertEqual(special.issued(Path(folder), 1, both),
                             {h224(first).hex(): 1, h224(second).hex(): 0})
            # The newest block of an issuer counts; the scan stops once each pool has one.
            self.assertEqual(special.issued(Path(folder), 2, both),
                             {h224(first).hex(): 2, h224(second).hex(): 0})
            self.assertEqual(special.issued(Path(folder), 2, {h224(first).hex()}),
                             {h224(first).hex(): 2})


class Representatives(unittest.TestCase):
    def cases(self, era=special.CONWAY, stock=None):
        return {name: (params, expected) for name, _, params, expected
                in special.cases(era, stock or stock_of())}

    def assertSame(self, expected, found):
        self.assertEqual(special.verdict(special.REPRESENTATIVES, expected, {"result": found}),
                         "match")

    def test_every_drep_as_ogmios_merges_the_node_answers(self):
        cases = self.cases()
        for name in ("delegateRepresentatives", "delegateRepresentatives-empty"):
            self.assertSame(EVERY, cases[name][1])

    def test_filters_keep_the_predefined_dreps_and_take_the_kind_of_a_credential(self):
        cases = self.cases()
        for name in ("delegateRepresentatives-unknown", "delegateRepresentatives-other-kind"):
            self.assertSame([ABSTAIN, NO_CONFIDENCE], cases[name][1])
        self.assertEqual(cases["delegateRepresentatives-other-kind"][0], {"scripts": ["11" * 28]})
        params, expected = cases["delegateRepresentatives-named"]
        busy = epoch.bech32_encode("drep_vkh", bytes.fromhex("11" * 28))
        self.assertEqual(params, {"keys": [busy, "22" * 28], "scripts": ["44" * 28] * 2})
        self.assertSame(EVERY, expected)
        # A script DRep in bech32 goes into "keys": its prefix says that it is a script.
        only = stock_of({SCRIPT: STATES[SCRIPT]})
        params, expected = self.cases(stock=only)["delegateRepresentatives-named"]
        script = epoch.bech32_encode("drep_script", bytes.fromhex("44" * 28))
        self.assertEqual(params, {"keys": [script], "scripts": ["44" * 28]})
        self.assertSame([registered(SCRIPT, 9, 0, [C]), ABSTAIN, NO_CONFIDENCE], expected)

    def test_before_conway_the_query_is_an_era_error(self):
        cases = self.cases(n2c.ERAS.index("Babbage"))
        pool = epoch.bech32_encode("pool", bytes.fromhex("01" * 28))
        self.assertEqual(cases["operationalCertificates"], (None, {pool: 3}))
        self.assertEqual({name: expected for name, (_, expected) in cases.items()
                          if name.startswith("delegate")},
                         {"delegateRepresentatives": None, "delegateRepresentatives-unknown": None})
        method = special.REPRESENTATIVES
        error = {"error": dict(special.UNAVAILABLE)}
        self.assertEqual(special.verdict(method, None, error), "match")
        error["error"]["data"] = None  # Ogmios v7.0.0 sends no data member
        self.assertNotEqual(special.verdict(method, None, error), "match")
        self.assertNotEqual(special.verdict(method, None, {"result": []}), "match")

    def test_a_difference_names_its_field(self):
        method = special.REPRESENTATIVES
        shuffled = copy.deepcopy(EVERY[::-1])
        shuffled[-1]["delegators"].reverse()
        self.assertEqual(special.verdict(method, EVERY, {"result": shuffled}), "match")
        stale = copy.deepcopy(EVERY)
        stale[0]["delegators"].append(person(C))
        self.assertIn("delegators", special.verdict(method, EVERY, {"result": stale}))
        self.assertIn("error", special.verdict(method, EVERY, {"error": special.UNAVAILABLE}))


class Pack(unittest.TestCase):
    def test_workload_accepts_the_pack_and_judges_exact_fields(self):
        info = {"profile": "vector-mainnet", "node": "cardano-node 10.5.3",
                "tip": {"slot": 1000, "hash": "ab" * 32, "block": 7}}
        requests = special.cases(special.CONWAY, stock_of())
        refused = ("refused", special.REPRESENTATIVES, None, None)
        with tempfile.TemporaryDirectory() as folder:
            special.write_pack(Path(folder), info, requests + [refused])
            manifest = json.loads((Path(folder) / "ogmios.manifest.json").read_bytes())
        workload.validate(manifest, frozen=True)
        entries = manifest["requests"]

        def judged(name, **answer):
            body = json.dumps({"jsonrpc": "2.0", "id": name, **answer}).encode()
            return workload.judge("ogmios", name, entries[name], 200, body)[0]

        shuffled = copy.deepcopy(EVERY[::-1])
        self.assertEqual(judged("delegateRepresentatives", result=shuffled), "ok")
        shuffled[-1]["stake"] = ada(11)
        self.assertEqual(judged("delegateRepresentatives", result=shuffled), "wrong")
        pool = epoch.bech32_encode("pool", bytes.fromhex("01" * 28))
        self.assertEqual(judged("operationalCertificates", result={pool: 3}), "ok")
        self.assertEqual(judged("operationalCertificates", result={pool: 4}), "wrong")
        self.assertEqual(judged("refused", error=special.UNAVAILABLE), "ok")
        self.assertNotEqual(judged("refused", result=[]), "ok")


if __name__ == "__main__":
    unittest.main()
