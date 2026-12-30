"""Tests of transitions.py on synthetic chains: python3 -m unittest discover -s tools/transitions"""

import base64
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import transitions  # noqa: E402
import byron  # noqa: E402
import epoch  # noqa: E402
import n2c  # noqa: E402
import utxo  # noqa: E402

# A public address of the preprod Byron genesis.
ADDRESS = "FHnt4NL7yPXhCzCHVywZLqVsvwuG3HvwmjKXQJBrXh3h2aigv6uxkePbpzRNV8q"


def write_chunk(folder, number, blocks):
    """An ImmutableDB chunk of (era tag, slot or EBB epoch, block) with its indexes."""
    data, index = b"", b""
    for era, slot, block in blocks:
        item = bytes([0x82, era]) + block
        header_hash = hashlib.blake2b(item, digest_size=32).digest()
        index += len(data).to_bytes(8) + bytes(8) + header_hash + slot.to_bytes(8)
        data += item
    (folder / f"{number:05}.chunk").write_bytes(data)
    (folder / f"{number:05}.primary").write_bytes(b"")
    (folder / f"{number:05}.secondary").write_bytes(index)


def indefinite(*items):
    return b"\x9f" + b"".join(items) + b"\xff"


def transaction(inputs, outputs):
    """A Byron transaction of (txid, index) inputs and (address bytes, coin) outputs."""
    spends = [b"\x82\x00\xd8\x18" + n2c.encode(n2c.encode([bytes.fromhex(txid), index]))
              for txid, index in inputs]
    pays = [b"\x82" + address + n2c.encode(coin) for address, coin in outputs]
    return b"\x83" + indefinite(*spends) + indefinite(*pays) + b"\xa0"


def main_block(*transactions):
    """[header, [transaction payload, ssc, delegation, update], extra]"""
    payload = indefinite(*(b"\x82" + tx + b"\x80" for tx in transactions))
    return b"\x83\x80\x84" + payload + b"\x80\x80\x80" + b"\x80"


class Switches(unittest.TestCase):
    def chain(self, chunks):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        for number, blocks in enumerate(chunks):
            write_chunk(Path(folder.name), number, blocks)
        return transitions.boundaries(transitions.scan(Path(folder.name))[1])

    def test_one_check_per_chunk_with_switches_and_the_skipped_eras(self):
        found = self.chain([
            [(0, 0, b"\x80"), (1, 5, b"\x80")],
            [(1, 21601, b"\x80"), (2, 21700, b"\x80"), (3, 22000, b"\x80")],
            [(3, 43300, b"\x80"), (6, 43400, b"\x80")],
        ])
        self.assertEqual({prefix: (item["eras"], item["skipped"]) for prefix, item in found.items()},
                         {1: (["Byron"], []), 2: (["Shelley", "Allegra"], []),
                          3: (["Babbage"], ["Mary", "Alonzo"])})
        self.assertEqual([block["slot"] for block in found[1]["first_blocks"]
                          + found[2]["first_blocks"] + found[3]["first_blocks"]],
                         [0, 21700, 22000, 43400])

    def test_a_chain_that_starts_after_byron(self):
        found = self.chain([[(6, 231, b"\x80")], [(6, 21600, b"\x80")]])
        self.assertEqual(found[1]["eras"], ["Babbage"])
        self.assertEqual(found[1]["skipped"], ["Byron", "Shelley", "Allegra", "Mary", "Alonzo"])
        self.assertEqual(list(found), [1])


class Addresses(unittest.TestCase):
    def test_avvm_key_gives_the_output_of_the_stock_node(self):
        # A Cardano mainnet genesis key whose output the stock node still holds at epoch 208.
        key = base64.urlsafe_b64decode("rc3BqTzQMdCYknx2MVVmTICt-W-SD62MXZV5hldKxZo=")
        address = transitions.redeem_address(key)
        self.assertEqual(address.hex(), "82d818582183581c14bd6b61b88f370921c79d31144a9d65e5abf9b2"
                         "12cf53574981ce09a0021a769c945a")
        self.assertEqual(utxo.blake2b(address),
                         "010da27933f1aa2b4b211d2cd96b33a4f9242043ed6bc1469afed1cb2e464050")


class Verdict(unittest.TestCase):
    def compared(self, stock, ours):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        root = Path(folder.name)
        for name, document in (("stock-epoch.json", stock), ("marrow-epoch.json", ours)):
            (root / name).write_text(json.dumps({"format": epoch.FORMAT} | document))
        return transitions.compared(root) | {"utxo": {"equal": True}}

    def test_byron_requires_both_the_stock_snapshot_and_the_independent_replay(self):
        checked = {key: {"equal": True} for key in ("byron", "utxo")}
        self.assertEqual(transitions.verdict(0, "Byron", checked, "")[0], "pass")
        for key in checked:
            self.assertEqual(transitions.verdict(0, "Byron", {key: checked[key]}, "")[0], "fail")
            changed = checked | {key: {"equal": False}}
            self.assertEqual(transitions.verdict(0, "Byron", changed, "")[0], "fail")

    def test_a_field_that_one_side_lacks_is_no_pass(self):
        full = {"epoch": 1, "pots": {"fees": 2}, "rows": {"accounts": []}}
        self.assertEqual(transitions.verdict(0, "Shelley", self.compared(full, full), "")[0], "pass")
        for ours in ({"epoch": 1, "rows": {"accounts": []}}, {"epoch": 1, "pots": {"fees": 2}}):
            found = self.compared(full, ours)
            self.assertNotEqual(transitions.verdict(0, "Shelley", found, "")[0], "pass")


class ByronLedger(unittest.TestCase):
    def ledger(self, blocks):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        root = Path(folder.name)
        write_chunk(root, 0, blocks)
        genesis = root / "genesis.json"
        genesis.write_text(json.dumps({"nonAvvmBalances": {ADDRESS: "100"}, "avvmDistr": {}}))
        return transitions.byron_ledger(root, 1, genesis, False)

    def test_snapshot_requires_the_exact_point_and_recovers_all_four_words(self):
        tip = {"era": "Byron", "slot": 55, "block": 3, "hash": "ab" * 32}
        address = utxo.address_bytes(ADDRESS)
        txid = bytes(range(32))
        words = tuple(int.from_bytes(txid[i:i + 8], "little") for i in range(0, 32, 8))
        state = [55, [1, bytes.fromhex(tip["hash"])], {(words, 3): [address, 99]}, [], []]
        for fields in (3, 4):
            history = [[[0] * fields, [[1, 3], state, []]]]
            snapshot = n2c.encode([1, [history, []] + ([[]] if fields == 4 else [])])
            self.assertEqual(byron.outputs(snapshot, tip),
                             [(txid.hex(), 3, address.hex(), 99, "-", "-", "-")])
            for bad in (dict(tip, slot=56), dict(tip, hash="cd" * 32), dict(tip, block=4)):
                with self.assertRaisesRegex(utxo.Bad, "requested tip"):
                    byron.outputs(snapshot, bad)

    def test_spends_and_creates_outputs(self):
        raw = utxo.address_bytes(ADDRESS)
        genesis = (utxo.blake2b(raw), 0)
        spend = transaction([genesis], [(raw, 60), (raw, 39)])
        rows, count = self.ledger([(0, 0, b"\x83\x80\x80\x80"), (1, 1, main_block(spend))])
        txid = utxo.blake2b(spend)
        self.assertEqual(rows, [(txid, 0, raw.hex(), 60, "-", "-", "-"),
                                (txid, 1, raw.hex(), 39, "-", "-", "-")])
        self.assertEqual(count, 1)

    def test_refuses_a_spent_input(self):
        raw = utxo.address_bytes(ADDRESS)
        spend = transaction([(utxo.blake2b(raw), 0)], [(raw, 99)])
        with self.assertRaises(utxo.Bad):
            self.ledger([(1, 1, main_block(spend, spend))])


if __name__ == "__main__":
    unittest.main()
