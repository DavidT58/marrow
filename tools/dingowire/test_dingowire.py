"""Tests of compare.py, clients.py and current.py:

    python3 -m unittest discover -s tools/dingowire"""
import unittest
from unittest import mock

import clients
import compare
import current
import wire


def ok(*parts, complete=True):
    return compare.Answer("ok", tuple(bytes.fromhex(p) for p in parts), complete)


CLOSED = compare.Answer("closed")


def sizes(capacity, size=0):
    """MsgReplyGetSizes [10, [capacity, size, transactions]]."""
    return compare.Answer("ok", (wire.n2c.encode([10, [capacity, size, 0]]),))


class Classes(unittest.TestCase):
    """An incompatible reply must never count as a match."""

    def test_a_refusal_or_partial_reply_is_no_match(self):
        answer = ok("820401")
        self.assertEqual(compare.classify({"stock": answer, "dingo": CLOSED, "marrow": answer}),
                         "dingo-differs")
        self.assertEqual(compare.classify(dict.fromkeys(compare.NODES, CLOSED)), "all-refuse")
        self.assertEqual(compare.verdict("stock", CLOSED, "marrow", CLOSED), "both-refuse")
        partial = ok("820401", complete=False)
        self.assertEqual(compare.classify({"stock": partial, "dingo": answer, "marrow": answer}),
                         "marrow-follows-dingo")
        self.assertEqual(compare.verdict("stock", partial, "dingo", answer), "differ")

    def test_a_version_that_marrow_refuses_is_not_same(self):
        answer = ok("820401")
        self.assertEqual(compare.classify({"stock": answer, "dingo": answer}),
                         "without-marrow-same")
        self.assertEqual(compare.classify({"dingo": answer}), "dingo-only-version")


class Differences(unittest.TestCase):
    def test_the_path_and_values_of_the_first_difference(self):
        # [4, [[1, h'00'], [24(<<[2, 0]>>)]]] against the same with [2, 1] inside tag 24
        left, right = ok("8204828201410081d81843820200"), ok("8204828201410081d81843820201")
        self.assertEqual(compare.difference(left, right, "stock", "dingo"),
                         {"reply": 0, "path": "$[1][1][0]#24[1]", "stock": "0", "dingo": "1"})

    def test_an_embedded_partial_reply_stays_readable(self):
        # A stock node 10.x DebugLedgerConfig declares two items and writes one.
        self.assertEqual(compare.render(compare.tree(bytes.fromhex("82048201"))),
                         "[4,[1,<partial>]]")
        self.assertEqual(compare.shape(bytes.fromhex("82048201")), "partial")


class Grouping(unittest.TestCase):
    def test_equal_rows_join_their_versions(self):
        results = compare.Results()
        for version in (16, 17, 19):
            results.add("hfc", "GetCurrentEra", version,
                        dict.fromkeys(compare.NODES, ok("820401")))
        results.add("hfc", "GetCurrentEra", 18,
                    {"stock": ok("820401"), "dingo": CLOSED, "marrow": ok("820401")})
        self.assertEqual({(row["class"], row["versions"]) for row in results.list()},
                         {("same", "16-17,19"), ("dingo-differs", "18")})


class Reasons(unittest.TestCase):
    """A tag says why a row differs; it never hides another difference."""

    def reasons(self, answers):
        return compare.Results().reasons("monitor", "sizes", 20, answers)

    def test_capacity_only_when_nothing_else_differs_and_marrow_is_dingo(self):
        self.assertEqual(self.reasons({"stock": sizes(358400), "dingo": sizes(1048576),
                                       "marrow": sizes(1048576)}), ["capacity"])
        # A third capacity, or another size, stays unexplained.
        self.assertEqual(self.reasons({"stock": sizes(358400), "dingo": sizes(1048576),
                                       "marrow": sizes(129024)}), [])
        self.assertEqual(self.reasons({"stock": sizes(358400), "dingo": sizes(1048576, 7),
                                       "marrow": sizes(1048576, 7)}), [])

    def test_the_lab_immutable_tip_needs_a_stock_answer(self):
        same = {"dingo": ok("820401"), "marrow": ok("820401")}
        self.assertEqual(compare.Results().reasons("acquire", "immutable", 20, same), [])
        self.assertEqual(compare.Results().reasons("acquire", "immutable", 20,
                                                   {"stock": ok("820402"), **same}),
                         ["lab-immutable-tip"])

    def test_version_23_is_extra_only_where_stock_refuses_it(self):
        results = compare.Results()
        results.stock_versions = [16, 17, 18, 19, 20]
        for version in (20, 23):
            results.add("hfc", "GetCurrentEra", version,
                        {"dingo": ok("820401"), "marrow": ok("820402")})
        self.assertEqual({(row["versions"], tuple(row.get("why", ()))) for row in results.list()},
                         {("20", ()), ("23", ("v23-extra",))})


class ReadOnly(unittest.TestCase):
    def test_no_submission_and_no_message_before_its_version(self):
        sent = []

        def record(path, magic, version, protocol, messages, timeout=None):
            sent.extend((version, protocol, wire.n2c.decode(message)) for message, _ in messages
                        if message is not None)
            return compare.Answer("ok", (wire.n2c.encode([10, [1, 0, 0]]),))

        accepted = {node: [10, 12, 20, 23] for node in compare.NODES}
        results = compare.Results()
        points = [(slot, bytes([slot]) * 32) for slot in range(1, 8)]
        with mock.patch.object(compare, "session", record):
            compare.mempool(dict.fromkeys(compare.NODES), 1, accepted, results, 1, 0, 7,
                            read_only=True)
            compare.chain_sync(dict.fromkeys(compare.NODES), 1, accepted, results, points, [],
                               read_only=True)
        monitor = [(version, message[0]) for version, protocol, message in sent
                   if protocol == wire.TX_MONITOR]
        self.assertFalse([p for _, p, _ in sent if p == wire.TX_SUBMISSION])
        self.assertEqual({v for v, _ in monitor}, {12, 20, 23})  # the monitor exists from 12
        self.assertEqual({v for v, tag in monitor if tag == 11}, {20, 23})  # measures from 20
        intersects = [point[1] for _, protocol, message in sent
                      if protocol == wire.CHAIN_SYNC and message[0] == 4
                      for point in message[1] if point]
        self.assertTrue(set(intersects) <= {header for _, header in points})

    def test_acquisitions_name_only_the_tip(self):
        point = [5, bytes([5]) * 32]
        for version in (9, 16, 23):
            for _, messages in compare.read_only_acquisitions(version, point):
                named = [m[1] for m in messages if m[0] in (0, 6)]
                self.assertEqual(named, [point] * len(named))

    def test_ogmios_probes_that_must_be_refused_or_submit_are_dropped(self):
        def probe(name, method, errors=()):
            return clients.check.Probe("ogmios", name, [(method, None)], errors=errors)

        kept = clients.read_only_probes([
            probe("tip", "queryNetwork/tip"), probe("mempool", "acquireMempool"),
            probe("not on chain", "findIntersection", (1000,)),
            probe("evaluate", "evaluateTransaction"), probe("submit", "submitTransaction")])
        self.assertEqual([p.name for p in kept], ["tip", "mempool"])


class Clients(unittest.TestCase):
    def test_extra_version_is_not_an_unsupported_client(self):
        probe = clients.check.Probe("cli", "query tip", [])
        results = {node: {"status": "ok", "value": {}} for node in compare.NODES}
        results["stock"] = {"status": "unavailable", "value": "digest"}
        offers = {"stock": ["propose [23], refused"], "dingo": ["propose [23], accept 23"],
                  "marrow": ["propose [23], accept 23"]}
        served = clients.support(offers, ())
        self.assertEqual(served, {"stock": "refused", "dingo": "ok", "marrow": "ok"})
        limits = dict.fromkeys(compare.NODES, 1048576)
        self.assertEqual(clients.reasons(probe, results, served, offers, 1, limits),
                         ["v23-extra"])
        offers["marrow"] = ["propose [16, 17, 18, 19, 20], refused"]
        offers["stock"] = offers["marrow"]
        served = clients.support(offers, ())
        self.assertEqual(clients.reasons(probe, results, served, offers, 1, limits),
                         ["unsupported-client"])
        self.assertEqual(clients.support({"dingo": ["propose [16, 17], accept 17"]},
                                         {"dingo": None}), {"dingo": "cannot-start"})

    def test_capacity_is_explained_also_where_dingo_cannot_serve_the_client(self):
        probe = clients.check.Probe("cli", "query tx-mempool info", [])

        def results(capacity, transactions=0):
            found = {node: {"status": "ok", "value": {"capacityInBytes": capacity,
                                                      "numberOfTxs": transactions}}
                     for node in compare.NODES}
            found["stock"]["value"] = {"capacityInBytes": 358400, "numberOfTxs": 0}
            found["dingo"] = {"status": "failed", "value": None}
            return found

        limits = {"stock": 358400, "dingo": 1048576, "marrow": 1048576}
        self.assertTrue(clients.capacity_only(probe, results(1048576), limits))
        self.assertFalse(clients.capacity_only(probe, results(129024), limits))
        self.assertFalse(clients.capacity_only(probe, results(1048576, 7), limits))
        self.assertFalse(clients.capacity_only(probe, results(1048576),
                                               {**limits, "marrow": 129024}))


class Current(unittest.TestCase):
    def test_every_difference_stays_in_the_matrix(self):
        def client(probe, kind, why, stock, marrow):
            row = {"client": "cli", "probe": probe, "class": kind,
                   "dingo": {"status": "ok", "sha256": "d"}, "stock": stock, "marrow": marrow}
            return {**row, "why": why} if why else row

        alike = {"client": "old", "probe": "tip", "class": "same",
                 "reply": {"status": "ok", "sha256": "a"}}
        refused, answered = {"status": "failed"}, {"status": "ok", "sha256": "a"}
        result = {
            "stock": "node", "chunks": 1, "era": "Shelley", "working": {}, "mempool_capacity": {},
            "wire": [{"group": "hfc", "name": "era", "class": "same"},
                     {"group": "monitor", "name": "sizes", "class": "dingo-differs",
                      "versions": "20"},
                     {"group": "monitor", "name": "sizes", "class": "no-stock-same",
                      "versions": "23", "why": ["v23-extra"]},
                     {"group": "acquire", "name": "immutable", "class": "all-differ",
                      "versions": "16"}],
            "clients": [alike,
                        client("tip", "marrow-follows-dingo", ["v23-extra"], refused, answered),
                        client("utxo", "all-differ", ["v23-extra"], refused,
                               {"status": "ok", "sha256": "m"}),
                        client("pool", "marrow-differs", [], answered, refused)],
            "client_versions": {"old": "1", "cli": "2"},
            "negotiation": {"old": {}, "cli": {}}, "client_support": {"old": {}, "cli": {}},
        }
        found = current.network(result)
        listed = [name for group in found["differences"] for name in group["probes"]]
        self.assertEqual(sorted(listed), ["acquire/immutable [16]", "monitor/sizes [20]",
                                          "monitor/sizes [23]", "pool", "tip", "utxo"])
        self.assertEqual(found["marrow_without_reason"], ["acquire/immutable [16]", "cli pool"])
        self.assertEqual(found["wire"], {
            "probes": 3, "at_stock_versions": 3, "all_three_alike": 1, "marrow_as_stock": 2,
            "extra_version": 1, "extra_version_marrow_as_dingo": 1})
        self.assertEqual(found["v23"], {"same_as_stock_through_another_client": 1,
                                        "not_confirmed": ["cli utxo"]})
        self.assertEqual(found["clients"]["cli"]["ok"], {"stock": 1, "dingo": 3, "marrow": 2})


if __name__ == "__main__":
    unittest.main()
