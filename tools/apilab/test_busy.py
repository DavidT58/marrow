"""busy.py on small chains: the pages and totals of the largest and of the most active address:
python3 -m unittest discover -s tools/apilab -p test_busy.py"""
from decimal import Decimal
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

import busy  # noqa: F401  first: values puts tools/state and tools/reference on the path
import epoch
import utxo
from test_values import PARAMETERS, Raw, cbor, praos_block, write_chunk

HERE = Path(__file__).resolve().parent
START = 1704067200  # 2024-01-01T00:00:00Z
# Genesis funds, a script address, a key address and a small one.
G, S, A, C = (bytes([head]) + letter * 28
              for head, letter in ((0x60, b"G"), (0x70, b"S"), (0x60, b"A"), (0x60, b"C")))
# Two policies and their units. The byte order of the names "ab" and "b" is not that of CBOR.
L, P = b"L" * 28, b"P" * 28
ZZ, AB, B = L.hex() + "7a7a", P.hex() + "6162", P.hex() + "62"


def text(address):
    return epoch.bech32_encode("addr_test", address)


def tx(spends, outputs, extra=()):
    """(body, id) of a transaction; an output is (address, value)."""
    body = cbor({0: [[bytes.fromhex(txid), n] for txid, n in spends],
                 1: [list(output) for output in outputs], 2: 0, **dict(extra)})
    return body, utxo.blake2b(body)


def sums(lovelace, *assets):
    """The amounts of an answer: lovelace, then each (unit, quantity) of `assets`."""
    return [{"unit": unit, "quantity": str(quantity)}
            for unit, quantity in (("lovelace", lovelace), *assets)]


class Chain:
    """Eight blocks (number 100 + n, slot 10 n + 5) and the stock state at the last one.

    Block 0 spends the genesis funds: A, seven outputs of G, S and C. Block 2 holds two
    transactions of A, so S gets outputs from each. Block 4 holds a failed one: its collateral
    of A comes back to A, and its S output is not made. Blocks 5 and 6 move on. A is in six
    transactions, S has six unspent outputs, G has seven but is genesis funded."""

    failed = {4: [0]}  # block: the indices of its invalid transactions

    def history(self):
        """The transactions, those of each block, and the outputs unspent at the end as
        {(transaction, index): output}, without those of G."""
        t0 = tx([(utxo.blake2b(G), 0)], [(A, 10), *[(G, 1)] * 7, (S, 5), (C, 7)])
        t1 = tx([(t0[1], 0)], [(S, 4), (S, 3), (A, 3)])
        t2 = tx([(t1[1], 2)], [(A, 2), (S, 1)])
        collateral = {13: [[bytes.fromhex(t2[1]), 0]], 16: [A, 2]}
        t3 = tx([(t2[1], 1)], [(S, 9)], collateral.items())
        t4 = tx([(t3[1], 1)], [(S, 1), (C, 1)])
        t5 = tx([(t0[1], 9)], [(A, 6), (S, 1)])
        unspent = {(0, 8): [S, 5], (1, 0): [S, 4], (1, 1): [S, 3], (2, 1): [S, 1],
                   (4, 0): [S, 1], (4, 1): [C, 1], (5, 0): [A, 6], (5, 1): [S, 1]}
        return (t0, t1, t2, t3, t4, t5), {0: [t0], 2: [t1, t2], 4: [t3], 5: [t4], 6: [t5]}, unspent

    def __init__(self, folder):
        txs, in_block, unspent = self.history()
        self.ids = [t[1] for t in txs]
        self.blocks, self.hashes, previous = [], [], None
        for n in range(8):
            stored, previous = praos_block(
                6, 100 + n, 10 * n + 5, previous, bytes(32),
                [(body, cbor({}), None) for body, _ in in_block.get(n, [])])
            if n in self.failed:  # the last item of the block names them
                stored = stored[:-1] + cbor(self.failed[n])
            self.blocks.append((stored, 10 * n + 5))
            self.hashes.append(previous.hex())

        unspent |= {(0, n): [G, 1] for n in range(1, 8)}
        self.utxos = {(self.ids[n], index): output for (n, index), output in unspent.items()}
        self.immutable = folder / "immutable"
        self.chunk(self.blocks)
        self.state = self.record(folder / "state", self.utxos)

    def chunk(self, blocks):
        self.immutable.mkdir(exist_ok=True)
        write_chunk(self.immutable, 0, blocks)

    def record(self, folder, utxos):
        folder.mkdir()
        parameters = json.loads(PARAMETERS.read_bytes(), parse_float=Decimal)
        point = {"slot": 75, "hash": self.hashes[-1]}
        files = {
            "point.json": {"network": "prime-testnet", "node": "10.1.4", "block": 107,
                           "era": "Babbage", **point},
            "tip.json": point,
            "epoch.json": {"format": epoch.FORMAT, "network": "prime-testnet", "point": point,
                           "epoch": 0, "parameters": {"current": {
                               name: epoch.ratio(parameters[key]) if name in epoch.RATIOS
                               else parameters[key] for name, key in epoch.PARAMETERS.items()}}},
            "shelley-genesis.json": {
                "systemStart": "2024-01-01T00:00:00Z", "epochLength": 1000, "slotLength": 1,
                "securityParam": 2160, "networkId": "Testnet", "initialFunds": {G.hex(): 1000}},
            "byron-genesis.json": {
                "protocolConsts": {"k": 2160}, "blockVersionData": {"slotDuration": "20000"},
                "nonAvvmBalances": {}, "avvmDistr": {}}}
        for name, content in files.items():
            (folder / name).write_text(json.dumps(content))
        shutil.copyfile(PARAMETERS, folder / "protocol-parameters.json")
        (folder / "utxo.cbor").write_bytes(cbor({Raw(cbor([bytes.fromhex(txid), n])): output
                                                 for (txid, n), output in utxos.items()}))
        return folder


class AssetChain(Chain):
    """The chain with native assets and a second failed transaction, in the last block. At the
    end, S holds assets. A, which sent all of its assets away, holds only a collateral return."""

    failed = {4: [0], 7: [0]}

    def history(self):
        t0 = tx([(utxo.blake2b(G), 0)],
                [(A, [10, {P: {b"b": 5, b"ab": 1}, L: {b"zz": 7}}]), *[(G, 1)] * 7,
                 (S, [5, {P: {b"b": 1}}]), (C, 7)],
                {9: {P: {b"b": 6, b"ab": 1}, L: {b"zz": 7}}}.items())
        t1 = tx([(t0[1], 0)], [(S, [4, {P: {b"b": 1}}]), (S, [3, {L: {b"zz": 7}}]),
                               (A, [3, {P: {b"b": 4, b"ab": 1}}])])
        t2 = tx([(t1[1], 2)], [(A, [2, {P: {b"b": 2}}]), (S, [1, {P: {b"b": 2, b"ab": 1}}])])
        first = {13: [[bytes.fromhex(t2[1]), 0]], 16: [A, [1, {P: {b"b": 2}}]]}
        t3 = tx([(t2[1], 1)], [(S, 9)], first.items())
        t4 = tx([(t3[1], 1), (t1[1], 1)],
                [(S, [1, {P: {b"b": 2}}]), (C, [1, {L: {b"zz": 7}}]), (S, 2)])
        t5 = tx([(t0[1], 9)], [(A, 6), (S, [1, {P: {b"b": 1}}])], {9: {P: {b"b": 1}}}.items())
        second = {13: [[bytes.fromhex(t5[1]), 0]], 16: [A, 5]}
        t6 = tx([(t5[1], 1)], [(C, 1)], second.items())
        unspent = {(0, 8): [S, [5, {P: {b"b": 1}}]], (1, 0): [S, [4, {P: {b"b": 1}}]],
                   (2, 1): [S, [1, {P: {b"b": 2, b"ab": 1}}]], (4, 0): [S, [1, {P: {b"b": 2}}]],
                   (4, 1): [C, [1, {L: {b"zz": 7}}]], (4, 2): [S, 2],
                   (5, 1): [S, [1, {P: {b"b": 1}}]], (6, 1): [A, 5]}
        return ((t0, t1, t2, t3, t4, t5, t6),
                {0: [t0], 2: [t1, t2], 4: [t3], 5: [t4], 6: [t5], 7: [t6]}, unspent)


def run(state, immutable, out, *args):
    return subprocess.run([sys.executable, HERE / "busy.py", "--state", state,
                           "--immutable", immutable, "--out", out, *args],
                          capture_output=True, text=True, timeout=120)


class Busy(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.chain = Chain(self.folder)

    def build(self, chain, folder="out"):
        """Run busy.py on `chain` with pages of two. Give sources.json and a function from a
        request name to its (path, expected body)."""
        out = self.folder / folder
        result = run(chain.state, chain.immutable, out, "--count", "2")
        self.assertEqual(result.returncode, 0, result.stderr)
        read = lambda name: json.loads((out / name).read_bytes())  # noqa: E731
        draft = read("blockfrost-busy.draft.json")
        frozen = read("blockfrost-busy.manifest.json")["requests"]
        self.assertEqual({name: entry["path"] for name, entry in frozen.items()},
                         {name: entry["path"] for name, entry in draft["requests"].items()})

        def request(name):
            return (draft["requests"][name]["path"],
                    read(f"expected/blockfrost-busy-{name}.json"))

        return read("sources.json"), request

    def test_pages_and_ranges_of_the_largest_and_the_most_active_address(self):
        chain = self.chain
        sources, request = self.build(chain)
        self.assertEqual(
            {label: (s["address"], s["transactions"], s["unspent_outputs"],
                     s["failed_transactions"]) for label, s in sources["subjects"].items()},
            {"largest": (text(S), 5, 6, 0), "active": (text(A), 6, 1, 1)})
        self.assertIn(text(G), sources["left_out"][0]["reason"])
        # The rows of A: (transaction, block, index in the block).
        rows = [{"tx_hash": chain.ids[t], "tx_index": index, "block_height": 100 + block,
                 "block_time": START + 10 * block + 5}
                for t, (block, index) in enumerate([(0, 0), (2, 0), (2, 1), (4, 0), (5, 0),
                                                    (6, 0)])]
        path = f"/addresses/{text(A)}/transactions"
        for name, query, wanted in (
                ("transactions", "?count=2", [0, 1]),
                ("transactions-desc", "?order=desc&count=2", [5, 4]),
                ("transactions-middle", "?count=2&page=2", [2, 3]),
                ("transactions-last", "?count=2&page=3", [4, 5]),
                ("range", "?from=102:0&to=105:0&count=2", [1, 2]),
                ("range-desc", "?from=102:0&to=105:0&order=desc&count=2", [4, 3]),
                ("range-page-2", "?from=102:0&to=105:0&count=2&page=2", [3, 4]),
                ("range-to-old", "?to=102&order=desc&count=2", [2, 1]),
                ("range-from", "?from=104&count=2", [3, 4]),
                ("range-tie", "?from=102:1&to=102:1&count=2", [2]),
                ("range-block", "?from=102&to=102&count=2", [1, 2])):
            with self.subTest(name):
                self.assertEqual(request(f"active-{name}"),
                                 (path + query, [rows[n] for n in wanted]))
        self.assertEqual(request("active-txs"),
                         (f"/addresses/{text(A)}/txs?count=2&page=2", chain.ids[2:4]))

        # The outputs of S in the order in which the blocks made them.
        made = [(0, 0, 8), (1, 2, 0), (1, 2, 1), (2, 2, 1), (4, 5, 0), (5, 6, 1)]
        for name, query, wanted in (
                ("utxos", "?count=2", [0, 1]), ("utxos-desc", "?order=desc&count=2", [5, 4]),
                ("utxos-middle", "?count=2&page=2", [2, 3]),
                ("utxos-last", "?count=2&page=3", [4, 5])):
            with self.subTest(name):
                sent, entries = request(f"largest-{name}")
                self.assertEqual(sent, f"/addresses/{text(S)}/utxos{query}")
                self.assertEqual(
                    [(e["tx_hash"], e["output_index"], e["block"]) for e in entries],
                    [(chain.ids[t], n, chain.hashes[block])
                     for t, block, n in (made[at] for at in wanted)])
        self.assertEqual(request("largest-address")[1],
                         {"address": text(S), "amount": [{"unit": "lovelace", "quantity": "15"}],
                          "stake_address": None, "type": "shelley", "script": True})

    def test_totals_and_extended_summaries_after_partial_spends_and_a_failed_transaction(self):
        sources, request = self.build(self.chain)
        # A sent 10 and got 3 back, sent 3 and got 2 back, lost 2 as collateral that came back,
        # sent those 2, and got 6.
        self.assertEqual(request("active-total"), (
            f"/addresses/{text(A)}/total",
            {"address": text(A), "received_sum": sums(23), "sent_sum": sums(17), "tx_count": 6}))
        self.assertEqual(request("largest-total")[1], {
            "address": text(S), "received_sum": sums(15), "sent_sum": sums(0), "tx_count": 5})
        for label, address, coin, script in (("active", A, 6, False), ("largest", S, 15, True)):
            amount = [{"unit": "lovelace", "quantity": str(coin), "decimals": 6,
                       "has_nft_onchain_metadata": False}]
            self.assertEqual(request(f"{label}-extended"), (
                f"/addresses/{text(address)}/extended",
                {"address": text(address), "amount": amount, "stake_address": None,
                 "type": "shelley", "script": script}))
        # Without native assets the lovelace pages are the UTxO pages, and no asset is asked for.
        self.assertEqual(request("largest-utxos-lovelace-middle")[0],
                         f"/addresses/{text(S)}/utxos/lovelace?count=2&page=2")
        for page in ("", "-desc", "-middle", "-last"):
            self.assertEqual(request(f"largest-utxos-lovelace{page}")[1],
                             request(f"largest-utxos{page}")[1])
        left = {entry["item"] for entry in sources["left_out"]}
        self.assertLessEqual({"largest-utxos-asset", "active-utxos-asset"}, left)

    def test_native_assets_and_an_unspent_collateral_return(self):
        (self.folder / "assets").mkdir()
        chain = AssetChain(self.folder / "assets")
        sources, request = self.build(chain)
        self.assertEqual(
            {label: (s["transactions"], s["failed_transactions"], s["unspent_outputs"],
                     s["unspent_collateral_returns"], s["native_assets_received"],
                     s["native_assets_unspent"]) for label, s in sources["subjects"].items()},
            {"largest": (5, 0, 6, 0, 3, 2), "active": (7, 2, 1, 1, 3, 0)})
        # S sent only the output that held zz: its other units are only in received_sum.
        self.assertEqual(request("largest-total"), (f"/addresses/{text(S)}/total", {
            "address": text(S), "received_sum": sums(17, (ZZ, 7), (AB, 1), (B, 7)),
            "sent_sum": sums(3, (ZZ, 7)), "tx_count": 5}))
        self.assertEqual(request("active-total")[1], {
            "address": text(A), "received_sum": sums(27, (ZZ, 7), (AB, 2), (B, 13)),
            "sent_sum": sums(22, (ZZ, 7), (AB, 2), (B, 13)), "tx_count": 7})
        self.assertEqual(request("largest-address")[1]["amount"], sums(14, (AB, 1), (B, 7)))
        # Five outputs of S hold b, the asset that most of them hold; one holds no asset.
        for name, path, wanted in (
                ("utxos-asset", f"{B}?count=2", [(0, 8), (1, 0)]),
                ("utxos-asset-desc", f"{B}?order=desc&count=2", [(5, 1), (4, 0)]),
                ("utxos-asset-middle", f"{B}?count=2&page=2", [(2, 1), (4, 0)]),
                ("utxos-asset-last", f"{B}?count=2&page=3", [(5, 1)]),
                ("utxos-lovelace", "lovelace?count=2", [(4, 2)])):
            with self.subTest(name):
                sent, entries = request(f"largest-{name}")
                self.assertEqual(sent, f"/addresses/{text(S)}/utxos/{path}")
                self.assertEqual([(chain.ids.index(e["tx_hash"]), e["output_index"])
                                  for e in entries], wanted)
        self.assertEqual(request("largest-utxos-asset-middle")[1][0]["amount"],
                         sums(1, (AB, 1), (B, 2)))
        # A holds no asset now: an asset that it spent gives no outputs.
        self.assertEqual(request("active-utxos-asset"), (f"/addresses/{text(A)}/utxos/{ZZ}", []))
        self.assertEqual([(chain.ids.index(e["tx_hash"]), e["output_index"])
                          for e in request("active-utxos-lovelace")[1]], [(6, 1)])
        # S holds assets, and A an unspent collateral return: neither has an /extended request.
        for label in ("largest", "active"):
            self.assertNotIn(f"{label}-extended", sources["blockfrost-busy"])

    def test_the_blocks_must_leave_the_outputs_of_the_node(self):
        chain = self.chain
        missing = dict(list(chain.utxos.items())[1:])
        state = chain.record(self.folder / "other", missing)
        result = run(state, chain.immutable, self.folder / "out")
        self.assertEqual(result.returncode, 2)
        self.assertIn("the blocks and utxo.cbor differ", result.stderr)

    def test_the_chain_must_be_whole_from_its_first_block(self):
        chain = self.chain
        for kept, message in ((chain.blocks[1:], "no earlier block or genesis made"),
                              (chain.blocks[:3] + chain.blocks[4:], "does not follow the block")):
            chain.chunk(kept)
            with self.subTest(message):
                result = run(chain.state, chain.immutable, self.folder / message[:2])
                self.assertEqual(result.returncode, 2)
                self.assertIn(message, result.stderr)


if __name__ == "__main__":
    unittest.main()
