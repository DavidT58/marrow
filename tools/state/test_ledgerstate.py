"""The node-to-client path of the oracle for Shelley to Babbage on cardano-node 11.2.4, on its
answers at two points of the public preprod chain (fixtures/epoch: the first Shelley prefix,
chunks 5, and the first Babbage one, chunks 165, of tools/reference/prefixes.json)."""

import json
import socket
import struct
import tempfile
import threading
import unittest
from fractions import Fraction
from pathlib import Path

import epoch
import ledgerstate
import n2c
import utxo

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures" / "epoch"
NAMES = {12: "new-epoch-state", 13: "chain-dep-state", 19: "pool-state", 20: "stake-snapshots",
         37: "stake-distribution", 10: "accounts", 22: "deposits"}


class Captured:
    """The node's recorded answers, as node_answer asks them of n2c.Client."""

    def __init__(self, folder):
        self.folder = folder

    def current(self, era, request):
        data = (self.folder / f"{NAMES[request[0]]}.cbor").read_bytes()
        return n2c.decode(data[1:])  # [result] of QueryIfCurrent


def dump(point, node=None):
    """The document and the check report of `epoch.py dump` from the recorded answers."""
    folder = FIXTURES / point
    node = node or Captured(folder)
    tip = json.loads((folder / "tip.json").read_text())

    def query(*what):
        return json.dumps(epoch.node_answer(node, tip["era"], 0, what)).encode()

    with tempfile.TemporaryDirectory() as scratch:
        shares = Path(scratch, "shares")
        shares.write_bytes(query("stake-distribution"))
        answers = {
            "ledger": epoch.read_json(query("ledger-state")),
            "chain": epoch.read_json(query("protocol-state")),
            "pools": epoch.read_json(query("pool-state", "--all-stake-pools")),
            "snapshot": epoch.read_json(query("stake-snapshot", "--all-stake-pools")),
            "distribution": epoch.read_json(shares.read_bytes()),
            "parameters": epoch.read_json((folder / "protocol-parameters.json").read_bytes()),
            "utxo": utxo.from_json((folder / "utxo.json").read_bytes()),
            "tip": tip, "network": "cardano-preprod", "window": Fraction(172800),
            "supply": 45_000_000_000_000_000, "mainnet": 0}
    document, internals = epoch.project(answers)
    return document, epoch.checks(document, internals, answers, query, 8)


class Preprod(unittest.TestCase):
    def test_babbage_state_agrees_with_the_nodes_other_queries(self):
        document, report = dump("preprod-babbage")
        self.assertEqual((document["epoch"], document["protocol"]["current"]), (12, [7, 0]))
        self.assertEqual(document["nonces"]["epoch"],
                         "40649b5f83c79f82255c1a4e143c144115f5bfb41408a18ea950a9a84b56a7d3")
        self.assertEqual(document["distribution"]["total"], 300_000_000_000_000)
        self.assertEqual(document["pots"]["deposits"], 1_506_000_000)
        for line in ("check stake-snapshot: mark, set and go of 3 pools",
                     "check stake-distribution: derived current stake of 3 pools",
                     "check pool-state: 3 pools",
                     "check protocol-parameters: version and 8 parameters",
                     "check stake-address-info: 3 of 3 accounts"):
            self.assertIn(line, report)

    def test_shelley_state_before_the_first_snapshot(self):
        document, report = dump("preprod-shelley")
        self.assertEqual((document["epoch"], document["protocol"]["current"]), (4, [2, 0]))
        self.assertEqual(document["parameters"]["current"]["d"], "1/1")
        self.assertEqual(document["distribution"], {"total": 0, "pools": {}})
        self.assertEqual(document["snapshots"]["mark"]["stake"], 0)
        self.assertEqual(document["snapshots"]["now"]["stake"], 300_000_000_000_000)
        self.assertIn("check stake-address-info: 3 of 3 accounts", report)

    def test_pending_reward_address_keeps_its_certificate_network(self):
        current, _, _, _ = Captured(FIXTURES / "preprod-babbage").current("Babbage", n2c.POOL_STATE)
        pool, registered = next(iter(current.items()))
        future = list(registered)
        future[5] = bytes([registered[5][0] ^ 1]) + registered[5][1:]
        state = ledgerstate.pool_state([current, {pool: future}, {}, {}], 0)[pool.hex()]
        self.assertEqual(state["poolParams"]["rewardAccount"]["network"], "Testnet")
        self.assertEqual(state["futurePoolParams"]["rewardAccount"]["network"], "Mainnet")
        with self.assertRaisesRegex(utxo.Bad, "reward account of the network"):
            ledgerstate.pool_state([{pool: future}, {}, {}, {}], 0)

    def test_another_encoding_is_refused(self):
        class Longer(Captured):
            def current(self, era, request):
                found = super().current(era, request)
                if request == n2c.NEW_EPOCH_STATE:
                    found[3][1][0][0].append({})  # PState with a fifth map
                return found

        with self.assertRaisesRegex(utxo.Bad, "PState"):
            dump("preprod-babbage", Longer(FIXTURES / "preprod-babbage"))


class Framing(unittest.TestCase):
    def test_reassembles_segments_and_refuses_an_era_mismatch(self):
        replies = [(0, n2c.encode([1, 23 | 0x8000, [1, False]])), (7, n2c.encode([1])),
                   # MsgResult [4, [{[0, key]: 1/2}]] and a mismatch with an indefinite array
                   (7, b"\x82\x04\x81\xa1\x82\x00\x58\x1c" + b"k" * 28 + b"\xd8\x1e\x82\x01\x02"),
                   (7, b"\x82\x04\x82\x9f\x01\xff\x02")]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, "node.socket")
            server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            server.bind(str(path))
            server.listen(1)

            def serve():
                connection, _ = server.accept()
                with connection, connection.makefile("rb") as requests:
                    for protocol, reply in replies:
                        requests.read(struct.unpack(">IHH", requests.read(8))[2])
                        for byte in reply:  # one segment per byte
                            header = struct.pack(">IHH", 0, 0x8000 | protocol, 1)
                            connection.sendall(header + bytes([byte]))

            thread = threading.Thread(target=serve)
            thread.start()
            try:
                with n2c.Client(path, 1, timeout=10) as node:
                    self.assertEqual(node.current("Babbage", n2c.NEW_EPOCH_STATE),
                                     {(0, b"k" * 28): Fraction(1, 2)})
                    with self.assertRaisesRegex(utxo.Bad, "not in era Babbage"):
                        node.current("Babbage", n2c.NEW_EPOCH_STATE)
            finally:
                thread.join(10)
                server.close()


if __name__ == "__main__":
    unittest.main()
