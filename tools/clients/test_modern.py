"""Tests of modern.py: python3 -m unittest discover -s tools/clients"""
import json
import socket
import tempfile
import threading
import unittest
from fractions import Fraction
from pathlib import Path

import modern

n2c = modern.n2c
ROOT = Path(__file__).resolve().parents[2]
BABBAGE, CONWAY = modern.BABBAGE, modern.CONWAY
GENESIS = {"maxLovelaceSupply": 1000, "protocolParams": {"poolDeposit": 7},
           "staking": {"pools": {"aa" * 28: {}}}}


def cbor(item):
    return n2c.encode(item)


def flat_parameters(length):
    """A pre-Conway list whose items name their index; major and minor are 100 and 0."""
    at = modern.FLAT_PARAMETERS[length]
    return [{at: 100, at + 1: 0}.get(i, i) for i in range(length)]


def nested(found):
    at = modern.FLAT_PARAMETERS[len(found)]
    return [*found[:at], found[at:at + 2], *found[at + 2:]]


class Conversions(unittest.TestCase):
    def test_history_and_era_start_bounds_gain_the_peras_round(self):
        # A bound past 2^64 ps is a tag 2 bignum; the list is indefinite and the last end null.
        bound = b"\x83\xc2\x49\x01" + bytes(8) + b"\x10\x01"
        later = b"\x84" + bound[1:] + b"\x00"
        params = cbor([100, 1000, [0, 200, [0]], 200])
        zero, zero_later = cbor([0, 0, 0]), cbor([0, 0, 0, 0])
        stock = (b"\x9f\x83" + zero + bound + params + b"\x83" + bound + b"\xf6" + params
                 + b"\xff")
        expected = (b"\x9f\x83" + zero_later + later + params + b"\x83" + later + b"\xf6"
                    + params + b"\xff")
        self.assertEqual(modern.history(stock), expected)
        self.assertEqual(modern.era_start(b"\x81" + bound), b"\x81" + later)
        self.assertEqual(modern.era_start(b"\x80"), b"\x80")

    def test_pre_conway_parameters_nest_the_protocol_version(self):
        for length in (18, 25, 23):
            self.assertEqual(modern.parameters(cbor(flat_parameters(length))),
                             cbor(nested(flat_parameters(length))), length)
        genesis = list(range(15))
        genesis[11] = flat_parameters(18)
        expected = [*genesis[:11], nested(genesis[11]), *genesis[12:]]
        self.assertEqual(modern.genesis_config(cbor(genesis)), cbor(expected))
        old, new = flat_parameters(23), nested(flat_parameters(23))
        for pending, later in (([0], [0]), ([1, old], [1, new]), ([2, [old]], [2, [new]])):
            self.assertEqual(modern.gov_state(cbor([{}, {}, old, old, pending])),
                             cbor([{}, {}, new, new, later]))

    def test_chain_state_forms_of_praos_and_tpraos(self):
        counters = {bytes([i]) * 28: i for i in range(24)}
        hashes = [[1, bytes([i]) * 32] for i in range(5)]
        praos = cbor([0, [[1, 9], counters, *hashes]])
        previous = cbor([1, b"\x55" * 32])
        converted = modern.chain_state(praos, lambda fields: previous)
        self.assertEqual(n2c.decode(converted)[1][4:], [hashes[2], [1, b"\x55" * 32], *hashes[3:]])
        # TPraos: [slot] for [1, slot] and more than 23 counters as an indefinite map.
        state = [[counters, hashes[0], hashes[1]], [hashes[2], hashes[3]], hashes[4]]
        converted = modern.chain_state(cbor([1, [[1, 9], state]]), None)
        self.assertEqual(n2c.decode(converted), [1, [[9], state]])
        self.assertIn(b"\xbf", converted)
        origin = modern.chain_state(cbor([1, [[0], [[{}, hashes[0], hashes[1]], *state[1:]]]]), None)
        self.assertEqual(n2c.decode(origin)[1][0], [])

    def test_version_23_sizes_each_pool_map_after_filtering(self):
        keys = [bytes([i]) * 28 for i in range(24)]
        stakes = {key: [1, 2, 3] for key in keys}
        snapshot = modern.stake_snapshots(cbor([stakes, 24, 48, 72]))
        self.assertEqual(snapshot, b"\x84\xbf" + cbor(stakes)[2:] + b"\xff" + cbor([24, 48, 72])[1:])
        short = cbor([dict(list(stakes.items())[:23]), 24, 48, 72])
        self.assertEqual(modern.stake_snapshots(short), short)

        # A selection of 24 keys has only 23 members of this distribution.
        entries = {key: [[1, 24], 2, bytes(32)] for key in keys}
        full = b"\x82\xbf" + cbor(entries)[2:] + b"\xff" + cbor(48)
        requested = set(keys[:23]) | {b"x" * 28}
        self.assertEqual(modern.pool_distribution(full, requested),
                         cbor([{k: entries[k] for k in keys[:23]}, 48]))
        self.assertEqual(modern.pool_distribution(full, {b"x" * 28}), cbor([{}, 48]))
        self.assertEqual(modern.pool_distribution(full, set()), full)

    def test_values_that_only_node_11_has(self):
        pool, other = b"\xaa" * 28, b"\xbb" * 28
        # [fraction of circulation, VRF] gains the lovelace: 3/8 of 800 is 300.
        stock = cbor({pool: [[3, 8], b"v" * 32]})
        self.assertEqual(n2c.decode(modern.stake_distribution(stock, 800)),
                         [{pool: [[3, 8], 300, b"v" * 32]}, 300])
        with self.assertRaises(modern.utxo.Bad):  # not the circulation of these fractions
            modern.stake_distribution(stock, 801)
        self.assertEqual(n2c.decode(modern.stake_distribution(cbor({}), 800)), [{}, 1])
        self.assertEqual(n2c.decode(modern.stake_snapshots(cbor([{}, 5, 0, 0]))), [{}, 5, 1, 1])
        distribution = cbor([{pool: [[1, 2], 4, b"v"], other: [[1, 2], 4, b"w"]}, 0])
        self.assertEqual(n2c.decode(modern.pool_distribution(distribution, {other})),
                         [{other: [[1, 2], 4, b"w"]}, 1])
        params = cbor([{pool: [1], other: [2]}, {}, {}, {other: 3}])
        self.assertEqual(n2c.decode(modern.pool_state(params, {pool}, 7))[3], {pool: 7, other: 3})
        with self.assertRaises(modern.Uncomparable):  # no stock value for a registered pool
            modern.pool_state(cbor([{other: [2]}, {}, {}, {}]), {pool}, 7)


class Inputs(unittest.TestCase):
    def test_transactions_with_fields_that_conway_removed(self):
        key = [0, b"k" * 28]
        for body, removed in (
                ({0: [], 6: [{}, 0]}, True),
                ({4: frozenset()}, False),
                ({4: [[0, key], [6, [0, {}]]]}, True),  # MIR after a registration
                ({4: [[0, key], [2, key, b"p" * 28]]}, False),
                ({0: [], 1: []}, False)):
            for era in ("Babbage", "Conway"):
                # A valid selection earlier in this block must survive a
                # transaction at the end that the tip era cannot decode.
                first = {0: [], 1: [], 2: 5}
                inputs = modern.chain.Inputs({"network_id": "Testnet"}, era)
                inputs.shelley_block(cbor([0, [first, body], [{}, {}], {}, []]), 6, (0, 0))
                picked = first if removed and era == "Conway" else body
                self.assertEqual(inputs.transaction[1], b"\x84" + cbor(picked) + b"\xa0\xf5\xf6")
                self.assertEqual(inputs.newest, modern.chain.blake256(cbor(body)))

    def test_the_sample_keeps_only_live_outputs_and_indexes_returned_collateral(self):
        inputs = modern.chain.Inputs({"network_id": "Testnet"}, "Conway")
        address = b"\x60" + bytes(28)
        payment = {1: [[address, 12], [address, 35]]}
        original = modern.chain.blake256(cbor(payment))
        refund = {0: [[original, 0]], 1: [[address, 7]], 13: [[original, 1]], 16: [address, 3]}
        returned = modern.chain.blake256(cbor(refund))
        inputs.shelley_block(cbor([0, [payment, refund], [{}, {}], {}, [1]]), 7, (0, 0))
        self.assertEqual(inputs.unspent_outputs(3), [(returned, 1, address), (original, 0, address)])

    def test_spent_eval_needs_the_actual_missing_spending_pointer(self):
        a, b = (bytes([i]) * 32 for i in (1, 2))
        body = {0: [[b, 0], [a, 0]], 1: []}
        pointer = {"purpose": "spend", "index": 1}
        error = {"code": 3110, "data": {"extraneousRedeemers": [pointer]}}
        failure = {"validator": pointer, "error": error}
        inputs = modern.chain.Inputs({"network_id": "Testnet"}, "Conway")
        inputs.points = [(slot, bytes(32)) for slot in range(8)]
        inputs.unspent[a, 0] = b"\x60" + bytes(28)
        tip = {"slot": 7, "hash": "00" * 32, "era": "Conway"}
        for redeemers in ([[0, 1, 0, [1, 1]]], {(0, 1): [0, [1, 1]]}):
            inputs.transaction = bytes(32), cbor([body, {5: redeemers}, True, {}])
            probe, = (p for p in modern.check.ogmios_probes("6.8.0", inputs, tip)
                      if p.name.startswith("evaluateTransaction"))
            self.assertEqual(probe.errors, (3010,))
            self.assertIsNone(probe.verify([{"error": {"code": 3010, "data": [failure]}}]))
            wrong = {"purpose": "spend", "index": 0}
            for cases in ([], [failure, failure], [dict(failure, error={"code": 3012})],
                          [dict(failure, validator=wrong)], [dict(failure, error={
                              "code": 3110, "data": {"extraneousRedeemers": [wrong]}})]):
                self.assertTrue(probe.verify([{"error": {"code": 3010, "data": cases}}]))
            inputs.transaction = bytes(32), cbor([body, {5: redeemers}, False, {}])
            self.assertFalse(inputs.spent_redeemers())
        inputs.transaction = bytes(32), cbor([body, {5: [[0, 0, 0, [1, 1]]]}, True, {}])
        self.assertFalse(inputs.spent_redeemers())


class Dispatch(unittest.TestCase):
    """Converter.answer: which stock questions give each version 23 answer."""

    def answer(self, era, query, replies):
        asked = []

        def ask(stock_query):
            asked.append(stock_query)
            return replies[stock_query]

        converter = modern.Converter("10.1.4", era, GENESIS, None)
        return converter.answer(cbor(query), ask), asked

    def test_wrapped_answers_and_the_eighth_era(self):
        params = flat_parameters(23)
        replies = {cbor([0, [0, [BABBAGE, [3]]]]): cbor([params])}
        (result, how), _ = self.answer(BABBAGE, [0, [0, [BABBAGE, [9, [3]]]]], replies)
        self.assertEqual(result, b"\x81\xd8\x18" + cbor(cbor(nested(params))))
        self.assertEqual(how, "converted-stock")
        replies = {cbor([0, [0, [CONWAY, [1]]]]):
                   b"\x82\x82\x06\x66Conway\x82\x05\x67Babbage"}
        (result, how), _ = self.answer(BABBAGE, [0, [0, [7, [1]]]], replies)
        self.assertEqual(result, b"\x82\x82\x07\x68Dijkstra\x82\x05\x67Babbage")
        self.assertEqual(how, "derived")
        (result, _), asked = self.answer(BABBAGE, [0, [1, [0], 7]], {})
        self.assertEqual((result, asked), (b"\x80", []))

    def test_stock_sets_and_the_empty_sets_that_mean_all_accounts(self):
        # Before Conway the stock reads the set of UTxO by TxIn without a tag, others with it.
        txins = [[b"t" * 32, 0]]
        stock = cbor([0, [0, [BABBAGE, [15, txins]]]])
        _, asked = self.answer(BABBAGE, [0, [0, [BABBAGE, [15, frozenset({(b"t" * 32, 0)})]]]],
                               {stock: cbor([{}])})
        self.assertEqual(asked, [stock])
        pools = cbor([0, [0, [BABBAGE, [17, frozenset({b"p" * 28})]]]])
        _, asked = self.answer(BABBAGE, [0, [0, [BABBAGE, [17, frozenset({b"p" * 28})]]]],
                               {pools: cbor([{}])})
        self.assertEqual(asked, [pools])
        # Node 11.2.4 takes an empty set as all accounts: they come from the ledger state of the
        # stock node, which then answers for them, script hashes first.
        key, script = [0, b"\x02" * 28], [1, b"\x01" * 28]
        accounts = {tuple(key): [], tuple(script): []}
        dstate = [[accounts, {}], {}, {}, []]
        nes = cbor([0, {}, {}, [0, [[[], [], dstate], 0], 0, 0], 0, [], 0])
        everyone = (b"\x82\x00\x82\x00\x82\x05\x82\x16\xd9\x01\x02\x82" + cbor(script)
                    + cbor(key))
        replies = {cbor([0, [0, [BABBAGE, [12]]]]): b"\x81" + nes, everyone: cbor([{}])}
        (result, how), asked = self.answer(BABBAGE, [0, [0, [BABBAGE, [22, frozenset()]]]],
                                           replies)
        self.assertEqual((result, how, asked[-1]), (cbor([{}]), "derived", everyone))

    def test_drep_delegations_invert_the_delegatees(self):
        key, script, other = [0, b"\x02" * 28], [1, b"\x01" * 28], [0, b"\x03" * 28]
        drep = [0, b"d" * 28]
        delegatees = cbor({tuple(script): drep, tuple(key): [2], tuple(other): drep})
        # DReps order keys, scripts, abstain; accounts order scripts first.
        self.assertEqual(n2c.decode(modern.drep_delegations(delegatees, set())),
                         {tuple(drep): [script, other], (2,): [key]})
        self.assertEqual(n2c.decode(modern.drep_delegations(delegatees, {(2,)})), {(2,): [key]})
        many = cbor({(0, bytes([i]) * 28): [0, bytes([i]) * 28] for i in range(24)})
        self.assertEqual(modern.drep_delegations(many, set())[0], 0xBF)


class StockNode:
    """A version 18 node socket with answers[query]; it records what reaches it."""

    def __init__(self, path, answers):
        self.answers, self.seen = answers, []
        self.server = socket.socket(socket.AF_UNIX)
        self.server.bind(str(path))
        self.server.listen()
        threading.Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            try:
                connection, _ = self.server.accept()
            except OSError:
                return
            threading.Thread(target=self.serve, args=(connection,), daemon=True).start()

    def serve(self, connection):
        with connection:
            while True:
                try:
                    protocol, payload = modern.read_segment(connection)
                except (OSError, EOFError):
                    return
                message = n2c.decode(payload)
                self.seen.append((protocol, message))
                if protocol == 0:
                    (version, data), = message[1].items()
                    reply = cbor([1, version, data])
                elif protocol == 9:
                    reply = cbor([8, True]) if message[0] == 7 else cbor([2, 5])
                elif message == [8]:
                    reply = b"\x81\x01"
                else:
                    reply = b"\x82\x04" + self.answers[payload[2:]]
                modern.write_segments(connection, 0x8000 | protocol, reply)


class Bridged(unittest.TestCase):
    def test_a_version_23_client_reads_the_converted_stock_node(self):
        params = flat_parameters(23)
        query = [0, [0, [BABBAGE, [3]]]]
        with tempfile.TemporaryDirectory() as folder:
            stock = StockNode(Path(folder) / "stock", {cbor(query): cbor([params])})
            converter = modern.Converter("10.1.4", BABBAGE, GENESIS, None)
            bridge = modern.Bridge(Path(folder) / "bridge", Path(folder) / "stock", converter)
            try:
                with n2c.Client(bridge.path, 1, timeout=10) as client:
                    self.assertEqual(client.query(query), cbor([nested(params)]))
                    # The stock node does not know a Dijkstra transaction: the bridge says no.
                    modern.write_segments(client.socket, 9, cbor([1]))
                    self.assertEqual(n2c.decode(modern.read_segment(client.socket)[1]), [2, 5])
                    for era, held in ((7, False), (5, True)):
                        modern.write_segments(client.socket, 9, cbor([7, [era, bytes(32)]]))
                        reply = n2c.decode(modern.read_segment(client.socket)[1])
                        self.assertEqual(reply, [8, held], era)
                    modern.write_segments(client.socket, 6, cbor([0, [5, b"tx"]]))
                    with self.assertRaises(EOFError):
                        modern.read_segment(client.socket)
            finally:
                bridge.close()
                stock.server.close()
        self.assertEqual(bridge.kinds, ["converted-stock"])
        self.assertIn("submit", "".join(bridge.errors))
        self.assertIn((0, [0, {0x8012: [1, False]}]), stock.seen)  # version 18 to the stock
        self.assertNotIn(6, [protocol for protocol, _ in stock.seen])
        self.assertNotIn([7, [7, bytes(32)]], [message for _, message in stock.seen])


class PreviousNonce(unittest.TestCase):
    def test_derivation_gives_the_published_epoch_nonce_of_real_headers(self):
        # Vector testnet, epoch 4 to 5: a checkpoint, the headers around the freeze point and
        # the first header of epoch 5. Koios gives the epoch 5 nonce.
        windows = n2c.decode((ROOT / "fixtures/nonces/vector-testnet.cbor").read_bytes())
        _, checkpoint, freeze, boundary = next(w for w in windows if w[0] == "mary-alonzo")
        known = json.loads((ROOT / "fixtures/headers/tpraos/vector-testnet-alonzo-302400.json")
                           .read_bytes())
        hashes = [None if value == [0] else value[1] for value in checkpoint[3:]]
        first = modern.Nonces(checkpoint[1], *hashes)
        tracker = modern.EpochNonces([[[0, 43200, 2], [], [86400]]], hashes[0], 2160, Fraction(1, 4))
        tracker.state = first
        for kind, header in [*freeze, *boundary]:
            slot = n2c.decode(header)[0][1]
            tracker.observe(slot, b"\x82" + bytes([kind]) + b"\x81" + header)
        state = tracker.state
        self.assertEqual((state.epoch, state.epoch_nonce.hex()),
                         (known["epoch"], known["epoch_nonce"]))
        self.assertEqual(state.previous, first.epoch_nonce)

    def test_indexed_slot_must_match_the_header(self):
        tracker = modern.EpochNonces([[[0, 0, 0], [], [100]]], bytes(32), 2, Fraction(1, 4))
        block = cbor([7, [[[0, 12, bytes(32), b"", b"", [b"n", b""]], b""], [], [], {}, []]])
        with self.assertRaisesRegex(modern.utxo.Bad, "indexed slot 13"):
            tracker.observe(13, block)


if __name__ == "__main__":
    unittest.main()
