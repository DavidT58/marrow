"""Tests of epoch_oracle.py: python3 -m unittest discover -s tools/clients

The inputs are stored answers of stock nodes: real prefixes of the Vector testnet (node 10.5.3) and
the Prime testnet (10.1.4) in fixtures/classicepoch, and a private devnet in fixtures/epochpulse
(10.1.4, 10.4.1, 10.5.3 and 11.2.4 on one chain, whose states differ in amounts). NODE11 holds the
SHA-256 of the answers of cardano-node 11.2.4 to DebugEpochState and DebugNewEpochState on the same
Vector testnet prefixes (loopback only, 2026-12-30).
"""
import hashlib
import json
import unittest
from pathlib import Path

import epoch_oracle
import modern

n2c, utxo, uint = modern.n2c, modern.utxo, modern.uint
items, entries, array, map_of = (epoch_oracle.items, epoch_oracle.entries, epoch_oracle.array,
                                 epoch_oracle.map_of)
FIXTURES = Path(__file__).resolve().parents[2] / "fixtures"
ALONZO, BABBAGE, CONWAY = 4, 5, 6
RELEASES, POINTS = ("10.1.4", "10.4.1", "10.5.3"), ("normal-0", "stale-0", "stale-3", "stale-done",
                                                    "late-0", "overdrawn-0", "overdrawn-done", "repaid-0")
NODE11 = {  # prefix: (era, epoch-state, new-epoch-state)
    "vector-testnet-3": (1, "e0bf6d414c879839a8a91473c6e96fbe5236d1c7756b12a6fb5cb2c9e6f5395c",
                         "a68c0233959e26b6ba6a35a96d898f024573c1efd23ee85cfeb336bc7502a1c7"),
    "vector-testnet-7": (2, "db6e1d63d3b2bbbc56b03625bcb6399ad8db787529494abb0c18bc15ed5b1aa3",
                         "3013e0178897c9353e814e0f3c7d8e2399bb6ee92cc64a5953846500477375af"),
    "vector-testnet-11": (3, "92e4a97b51f24369ff512a8cbdfff7c8ca847784f4a4c3a85f4b5df48d31ce43",
                          "999453b37bb2cd6bb73a424a51223f6148a1b855554be47efba6f25f86f63b77"),
    "vector-testnet-20": (4, "c90219f2cd57a06d1c8325d6b32a5940a585eebde59577a8f995e75dec0c62d0",
                          "e1aa07645b6deea2b99ed7eebdf07d04c287a1112c8a643609605c30c90b4f80"),
    "vector-testnet-35": (5, "b1842d00cee55ab76e4b1cba8237596dbe227606e283ca829c2f3c4031f2d726",
                          "2232a8386cac73fe42dc14127e6dd3fb52db23e0fb57c7b934b9e6ce951c6d0d"),
}
# The cost models in the parameters of a governance state, by era.
COST_MODELS = {ALONZO: 17, BABBAGE: 15, CONWAY: 15}


def result(path):
    """The item of a stored [result]."""
    return items(path.read_bytes(), 1)[0]


def chain(genesis, shelley_epoch):
    return epoch_oracle.Chain.of(json.loads(genesis.read_text()), [None, [[0, 0, shelley_epoch]]])


VECTOR = chain(FIXTURES / "genesisanswer/vector-testnet-shelley-genesis.json", 2)
PRIME = chain(FIXTURES / "genesisanswer/prime-testnet-shelley-genesis.json", 0)
DEVNET = chain(FIXTURES / "epochpulse/shelley-genesis.json", 0)


def convert(nes, era, facts=VECTOR):
    return epoch_oracle.new_epoch_state(nes, era, facts, modern.gov_state)


def at(data, *path):
    for step in path:
        data = items(data)[step] if isinstance(step, int) else dict(entries(data))[step]
    return data


def rewrite(data, path, change):
    """`data` with change(item) at `path` (array indices and encoded map keys)."""
    if not path:
        return change(data)
    step, *rest = path
    if isinstance(step, int):
        found = items(data)
        found[step] = rewrite(found[step], rest, change)
        return array(found)
    return map_of((key, rewrite(value, rest, change) if key == step else value)
                  for key, value in entries(data))


def without_v2(data, paths):
    """Without the PlutusV2 cost model of the parameters at `paths`: node 11.2.4 does not keep the
    one of a Babbage genesis (a release difference)."""
    for path in paths:
        data = rewrite(data, path, lambda models: map_of(
            (language, model) for language, model in entries(models) if language != uint(1)))
    return data


def shape(data):
    """The structure of an item: its lengths, keys, strings and simple values, without numbers."""
    major = data[0] >> 5
    if major in (0, 1) or data[0] == 0xFA:
        return "number"
    if major == 4:
        return [shape(item) for item in items(data)]
    if major == 5:
        return {key: shape(value) for key, value in entries(data)}
    if major == 6:
        reader = utxo.Cbor(data)
        reader.head()
        return data[:reader.at], shape(data[reader.at:])
    return data


class Node11(unittest.TestCase):
    def test_real_prefixes_from_shelley_to_babbage_are_exact(self):
        for name, (era, epoch_digest, new_epoch_digest) in NODE11.items():
            folder = FIXTURES / "classicepoch" / name
            nes = result(folder / "new-epoch-state.cbor")
            models = [[1, 1, 3, pp, COST_MODELS[era]] for pp in (2, 3)] if era in COST_MODELS else []
            answers = {
                epoch_digest: (epoch_oracle.epoch_state(
                    result(folder / "epoch-state.cbor"), items(nes)[0], era, VECTOR,
                    modern.gov_state), models),
                new_epoch_digest: (convert(nes, era), [[3, *path] for path in models])}
            for digest, (answer, paths) in answers.items():
                with self.subTest(name, digest=digest[:8]):
                    found = hashlib.sha256(without_v2(answer, paths)).hexdigest()
                    self.assertEqual(found, digest)

    def test_the_conway_devnet_has_node_11s_structure_and_pools(self):
        models = [[3, 1, 1, 3, *path, 15] for path in ([3], [4], [6, 1, 0, 2], [6, 1, 0, 3])]
        for release, point in ((r, p) for r in RELEASES for p in POINTS):
            with self.subTest(release=release, point=point):
                source = result(FIXTURES / f"epochpulse/{release}/{point}.cbor")
                want = result(FIXTURES / f"epochpulse/11.2.4/{point}.cbor")
                got = convert(source, CONWAY, DEVNET)
                self.assertEqual(shape(without_v2(got, models)), shape(want))
                self.assertEqual(at(got, 3, 1, 0, 1), at(want, 3, 1, 0, 1))  # PState
                self.assertEqual([items(at(got, 3, 2, i))[1:] for i in range(2)],  # mark, set
                                 [items(at(want, 3, 2, i))[1:] for i in range(2)])
                for index in range(3):  # each snapshot, from node 11's stake
                    _, delegations, pools = items(at(source, 3, 2, index))
                    snapshot = at(want, 3, 2, index, 0)
                    stake = map_of((credential, at(value, 0))
                                   for credential, value in entries(at(snapshot, 0)))
                    self.assertEqual(epoch_oracle.snapshot(array([stake, delegations, pools]),
                                                           CONWAY)[0], snapshot)


class Retained(unittest.TestCase):
    """Entries that a real ledger can keep or repeat survive, or the oracle refuses them."""

    def setUp(self):
        self.babbage = result(FIXTURES / "classicepoch/vector-testnet-35/new-epoch-state.cbor")
        self.stranger = array([uint(0), n2c.encode(bytes(28))])
        self.account = entries(at(self.babbage, 3, 1, 0, 2, 0, 0))[0][0]
        self.pool = entries(at(self.babbage, 3, 1, 0, 1, 0))[0][0]

    def test_drep_delegators_of_no_account_survive(self):
        conway = result(FIXTURES / "classicepoch/vector-testnet-946/new-epoch-state.cbor")
        drep = entries(at(conway, 3, 1, 0, 0, 0))[0][0]
        kept = rewrite(conway, [3, 1, 0, 0, 0, drep, 3], lambda delegators: epoch_oracle.set_of(
            [self.stranger, *epoch_oracle.set_items(delegators)], CONWAY))
        self.assertEqual(at(convert(kept, CONWAY), 3, 1, 0, 0), at(kept, 3, 1, 0, 0))

    def test_repeated_relays_and_dangling_pointers_survive(self):
        relay = array([uint(1), uint(3001), n2c.head(3, 4) + b"host"])
        pointer = array([uint(10**9), uint(0), uint(0)])
        kept = rewrite(self.babbage, [3, 1, 0, 1, 0, self.pool, 7], lambda _: array([relay, relay]))
        kept = rewrite(kept, [3, 1, 0, 2, 0, 1],
                       lambda pointers: map_of([*entries(pointers), (pointer, self.stranger)]))
        got = convert(kept, BABBAGE)
        self.assertEqual(at(got, 3, 1, 0, 0, 1, self.pool, 7), array([relay, relay]))
        self.assertEqual(entries(at(got, 3, 1, 0, 1, 0, 1))[-1], (pointer, self.stranger))

    def test_a_snapshot_keeps_delegators_without_stake_and_to_unlisted_pools(self):
        first, second = (credential for credential, _ in entries(at(self.babbage, 3, 2, 0, 0))[:2])
        retired = n2c.encode(bytes(28))
        kept = rewrite(self.babbage, [3, 2, 0, 0, first], lambda _: uint(0))
        kept = rewrite(kept, [3, 2, 0, 1, second], lambda _: retired)
        snapshot = at(convert(kept, BABBAGE), 3, 2, 0, 0)
        active, pools = dict(entries(at(snapshot, 0))), dict(entries(at(snapshot, 1)))
        self.assertNotIn(first, active)  # node 11 has no stake of 0
        self.assertEqual(at(active[second], 1), retired)
        self.assertNotIn(retired, pools)
        delegations = entries(at(kept, 3, 2, 0, 1))
        pool = dict(delegations)[first]
        count = sum(1 for _, other in delegations if other == pool)
        self.assertEqual(at(pools[pool], 9), uint(count))  # the account of stake 0 counts

    def test_pending_pool_updates_and_retirements_survive(self):
        retiring = map_of([(self.pool, uint(30))])
        kept = rewrite(self.babbage, [3, 1, 0, 1, 2], lambda _: retiring)
        self.assertEqual(at(convert(kept, BABBAGE), 3, 1, 0, 0, 3), retiring)
        prime = result(FIXTURES / "classicepoch/prime-testnet-80/new-epoch-state.cbor")
        updates = at(prime, 3, 1, 0, 1, 1)
        self.assertEqual(len(entries(updates)), 2)
        self.assertEqual(at(convert(prime, BABBAGE, PRIME), 3, 1, 0, 0, 2), updates)

    def test_genesis_accounts_get_node_11s_pointers(self):
        folder = FIXTURES / "classicepoch/prime-testnet-80"
        got = convert(result(folder / "new-epoch-state.cbor"), BABBAGE, PRIME)
        states, pointers = items(at(got, 3, 1, 0, 1, 0))
        keys = [array([uint(0), n2c.encode(key)]) for key in PRIME.stakers]
        registered = [array([uint(0), uint(0), uint(index)]) for index in range(len(keys))]
        self.assertEqual([at(states, key, 0) for key in keys], registered)
        self.assertEqual([at(pointers, pointer) for pointer in registered], keys)

    def test_states_that_node_11_cannot_hold_are_refused(self):
        element = [3, 1, 0, 2, 0, 0, self.account]
        pointers = array([array([uint(1), uint(0), uint(0)]), array([uint(2), uint(0), uint(0)])])
        cases = {
            "more than one pointer": rewrite(self.babbage, [*element, 1], lambda _: pointers),
            "not of the genesis": rewrite(self.babbage, [*element, 1], lambda _: array([])),
            "not registered": rewrite(self.babbage, [3, 1, 0, 1, 3], lambda paid: map_of(
                [*entries(paid), (n2c.encode(bytes(28)), uint(0))]))}
        for reason, nes in cases.items():
            with self.subTest(reason), self.assertRaisesRegex(epoch_oracle.NotDerivable, reason):
                convert(nes, BABBAGE)


if __name__ == "__main__":
    unittest.main()
