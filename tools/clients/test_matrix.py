"""Tests of matrix.py: python3 -m unittest discover -s tools/clients"""
import socket
import struct
import tempfile
import threading
import unittest
from pathlib import Path

import matrix

CHAIN = {"network": 0, "pools": [], "credentials": [], "outputs": [], "addresses": [],
         "dreps": [], "cold": [], "hot": [], "actions": []}


def sent(release, version, era):
    probes = matrix.probes(matrix.RELEASES[release], version, era, CHAIN, False)
    return {(p.group, p.name): matrix.n2c.encode(p.query) for p in probes}


class Questions(unittest.TestCase):
    def test_extended_serve_offer_requires_every_legacy_version_and_the_right_magic(self):
        versions = matrix.RELEASES["10.1.4"].versions
        def replies(version, offered, magic=3311):
            return {side: {"status": "ok", "reply": matrix.handshake_bytes(vs, version, net).hex()}
                    for side, vs, net in (("reference", versions, 3311), ("target", offered, magic))}
        expected = {*versions, 23}
        for version in (None, 19, 23):
            self.assertEqual(matrix.serve_verdict(replies(version, expected), versions, version, 3311), "serve-offer")
            for wrong in (versions, expected - {13}, expected | {22}):
                if version != 23 or 23 not in wrong:
                    self.assertEqual(matrix.serve_verdict(replies(version, wrong), versions, version, 3311), "differ")
        self.assertEqual(matrix.serve_verdict(replies(23, expected, 42), versions, 23, 3311), "differ")
        self.assertEqual(matrix.serve_verdict(replies(18, expected), versions, 18, 3311), "match")

    def test_encodings_of_the_consensus_golden_queries(self):
        # golden/cardano/QueryVersion2/CardanoNodeToClientVersion14 of ouroboros-consensus
        # 358305b09f8f: the block query of the top-level [0, query].
        conway, byron = sent("10.1.4", 18, 6), sent("10.1.4", 18, 0)
        for found, key, golden in (
                (conway, ("hfc", "GetInterpreter"), "82028100"),
                (conway, ("hfc", "GetEraStart/Shelley"), "8301810001"),
                (byron, ("ledger", "Byron.GetUpdateInterfaceState"), "8200820000"),
                (conway, ("ledger", "1.GetEpochNo"), "820082068101"),
                (conway, ("ledger", "5.GetStakeDistribution"), "820082068105"),
                (conway, ("ledger", "11.GetGenesisConfig"), "82008206810b")):
            self.assertEqual(found[key].hex(), "8200" + golden, key)

        # Its rewards query has a mixed set: tag 258, lovelace first, script before key.
        key = bytes.fromhex("a646474b8f5431261506b6c273d307c7569a4eb6c96b42dd4a29520a")
        script = bytes.fromhex("e0a714319812c3f773ba04ec5d6b3ffcd5aad85006805b047b082541")
        rewards = frozenset({(1, matrix.Credential((0, key))), (0, 100),
                             (1, matrix.Credential((1, script)))})
        self.assertEqual(
            matrix.n2c.encode([0, [6, [2, rewards]]]).hex(),
            "820082068202d90102838200186482018201581c" + script.hex()
            + "82018200581c" + key.hex())

    def test_versions_gate_the_queries_that_the_release_client_sends(self):
        def names(release, version, era):
            return {name for group, name in sent(release, version, era)
                    if group in ("top", "ledger")}

        self.assertNotIn("31.GetProposals/all", names("10.1.4", 16, 6))
        self.assertIn("31.GetProposals/all", names("10.1.4", 17, 6))
        self.assertNotIn("33.GetFuturePParams", names("10.1.4", 17, 6))
        self.assertIn("4.GetProposedPParamsUpdates", names("10.5.3", 19, 6))
        self.assertNotIn("4.GetProposedPParamsUpdates", names("10.5.3", 20, 6))
        self.assertNotIn("DebugLedgerConfig", names("10.5.3", 19, 6))
        self.assertIn("DebugLedgerConfig", names("10.5.3", 20, 6))
        self.assertNotIn("5.GetStakeDistribution", names("11.2.4", 23, 6))
        babbage = names("11.2.4", 23, 5)
        self.assertIn("24.GetGovState", babbage)
        self.assertNotIn("23.GetConstitution", babbage)


class Node:
    """A node-to-client server: answers[query] is the result of a query, None closes."""

    def __init__(self, path, answers, step):
        self.answers, self.step = answers, step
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
        with connection, connection.makefile("rb") as stream:
            while header := stream.read(8):
                _, protocol, size = struct.unpack(">IHH", header)
                payload = stream.read(size)
                message = matrix.n2c.decode(payload)
                if protocol == 0:  # accept the one proposed version
                    (version, data), = message[1].items()
                    reply = matrix.n2c.encode([1, version, data])
                elif message[0] == 0:
                    reply = b"\x81\x01"  # MsgAcquired
                else:
                    result = self.answers[payload[2:]]
                    if result is None:
                        return
                    reply = b"\x82\x04" + result
                try:
                    for at in range(0, len(reply), self.step):
                        part = reply[at:at + self.step]
                        connection.sendall(
                            struct.pack(">IHH", 0, 0x8000 | protocol, len(part)) + part)
                except OSError:
                    return  # the client stopped reading


def query(tag):
    return matrix.n2c.encode([0, [0, [6, [tag]]]])


class Comparison(unittest.TestCase):
    """Verdicts over real sockets, with results cut at different places."""

    def ask(self, cases, limit=1 << 20):
        with tempfile.TemporaryDirectory() as folder:
            nodes, links = [], []
            for side, step in (("stock", 3), ("target", 7)):
                path = Path(folder) / side
                nodes.append(Node(path, {query(t): c[side == "target"]
                                         for t, c in cases.items()}, step))
                links.append(matrix.Link(path, 1, 18, 10, [1, bytes(32)]))
            try:
                return [matrix.query_result(links, [0, [0, [6, [tag]]]], limit, 0.3)
                        for tag in cases]
            finally:
                for link in links:
                    link.drop()
                for node in nodes:
                    node.server.close()

    def test_only_answered_and_equal_results_match(self):
        # QueryIfCurrent results: [x] in the era, [a, b] for another era. The indefinite
        # array and the string split across segments must not end a result early.
        same = matrix.n2c.encode([[b"\x11" * 40, {1: 2}]])
        indefinite = b"\x81\x9f\x01\x5f\x42\xab\xcd\xff\xff"
        mismatch = matrix.n2c.encode([[b"Babbage", 5], [b"Conway", 6]])  # names as bytes
        found = self.ask({
            1: (same, same), 3: (indefinite, indefinite), 5: (mismatch, mismatch),
            7: (same, None), 8: (None, None), 11: (None, same), 13: (same, same)})
        self.assertEqual([f["verdict"] for f in found],
                         ["match", "match", "match", "target-refused", "unsupported",
                          "target-accepts", "match"])
        self.assertEqual(found[2]["reference"]["status"], "mismatch")

    def test_differences_report_the_first_byte_and_sizes(self):
        stock = matrix.n2c.encode([[1, b"abcdef", 3]])
        changed = matrix.n2c.encode([[1, b"abcxef", 3]])
        longer = matrix.n2c.encode([[1, b"abcdef", 3, 4]])
        found = self.ask({1: (stock, changed), 3: (stock, longer)})
        self.assertEqual([f["verdict"] for f in found], ["differ", "differ"])
        first = stock.index(b"d")
        self.assertEqual((found[0]["offset"], found[0]["path"]), (first, "$[0][1]"))
        self.assertEqual((found[0]["reference_byte"], found[0]["target_byte"]), ("64", "78"))
        self.assertEqual(found[1]["offset"], 1)  # the array header differs
        self.assertEqual((found[1]["reference"]["bytes"], found[1]["target"]["bytes"]),
                         (len(stock), len(longer)))

    def test_a_capped_result_is_not_a_match(self):
        big = matrix.n2c.encode([bytes(5000)])
        found = self.ask({7: (big, big), 1: (b"\x81\x01", b"\x81\x01")}, limit=1000)
        self.assertEqual([f["verdict"] for f in found], ["capped", "match"])

    def test_a_result_that_ends_early_is_compared_as_sent(self):
        # Node 10.5.3 ends DebugLedgerConfig one element early: an array of two with one.
        early, whole = b"\x81\x82\x01", b"\x81\x82\x01\x02"
        found = self.ask({1: (early, early), 3: (early, whole), 5: (b"\x81\x01", b"\x81\x01")})
        self.assertEqual([f["verdict"] for f in found], ["match", "differ", "match"])
        self.assertTrue(found[0]["reference"]["short"])
        self.assertEqual((found[1]["offset"], found[1]["target"]["bytes"]), (3, 4))


if __name__ == "__main__":
    unittest.main()
