"""Tests of prime11.py: python3 -m unittest discover -s tools/clients"""
import unittest

import matrix
import prime11


class Verdicts(unittest.TestCase):
    def test_a_probe_is_verified_only_if_no_comparison_contradicts_or_fails(self):
        # (node 11 against Marrow, converted 10.1.4 against Marrow, and against node 11)
        for oracle, marrow10, stock10, releases, marrow, verified in (
                ("differ", "PASS", "DIFF", "differ", "10.1.4", True),
                ("differ", "PASS", "UNCOMPARED", "unknown", "10.1.4", False),
                ("differ", None, "UNCOMPARED", "unknown", "unknown", False),
                ("differ", "DIFF", "PASS", "same", "neither", False),
                ("differ", "DIFF", "DIFF", "differ", "neither", False),
                ("differ", "PASS", "PASS", "same", "inconsistent", False),
                ("exact", "DIFF", "PASS", "same", "inconsistent", False),
                ("exact", "PASS", "DIFF", "differ", "inconsistent", False),
                ("exact", "DIFF", "DIFF", "differ", "11.2.4", False),
                ("exact", "PASS", "PASS", "same", None, True),
                ("exact", "UNCOMPARED", "UNCOMPARED", "unknown", None, True),
                ("exact", None, None, "unknown", None, True),
                ("exact", "PASS", "FAIL", "unknown", None, False),
                ("closed", "FAIL", "FAIL", "unknown", None, False),
                ("same-failure", "PASS", "PASS", "same", None, False),
                ("client-local", "UNCOMPARED", "UNCOMPARED", "unknown", None, True)):
            record = prime11.classify(oracle, marrow10, stock10)
            found = record["releases"], record.get("marrow"), record["verified"]
            self.assertEqual(found, (releases, marrow, verified), (oracle, marrow10, stock10))

    def test_a_difference_of_a_failed_client_probe_is_not_a_shared_failure(self):
        for verdict, stock, difference, local, expected in (
                ("PASS", "ok", "", False, "exact"),
                ("PASS", "ok", "", True, "client-local"),
                ("PASS", "unavailable", "", False, "closed"),
                ("FAIL", "error", "", False, "same-failure"),
                ("FAIL", "error", "stock error, target failed: closed", False, "differ"),
                ("DIFF", "ok", "$.slot: stock 1, target 2", False, "differ")):
            entry = {"verdict": verdict, "stock": stock, "difference": difference}
            self.assertEqual(prime11.client_oracle(entry, local), expected, (verdict, difference))

    def test_only_a_refusal_of_both_raw_queries_is_a_closure(self):
        def entry(verdict, reference, target):
            return {"verdict": verdict, "reference": {"status": reference},
                    "target": {"status": target}}

        for found, expected in (
                (entry("match", "ok", "ok"), "exact"),
                (entry("unsupported", "refused", "refused"), "closed"),
                (entry("unsupported", "refused", "timeout"), "same-failure"),
                (entry("unsupported", "timeout", "timeout"), "same-failure"),
                (entry("target-refused", "ok", "refused"), "differ"),
                ({"verdict": "target-refused", "target": {"status": "failed"}}, "differ")):
            self.assertEqual(prime11.raw_oracle(found), expected, found)

    def test_a_wrapped_probe_with_a_failed_control_is_not_verified(self):
        def report(*probes):
            return {"probes": [{"client": "raw", "probe": name, "verdict": verdict,
                                "compared": "derived", "message": ""} for name, verdict in probes]}

        raw = {"results": [{"group": "top", "name": "x+cbor", "verdict": "match", "query": "81"}]}
        for own, verified in (("PASS", True), ("DIFF", False), ("FAIL", False)):
            records = prime11.records_of(
                raw, {"probes": []}, report(("top/x", "PASS"), ("top/x+cbor", own)),
                report(("top/x", "PASS")), {"results": []}, 3311, {"top/x+cbor": "81"})
            self.assertEqual([r["verified"] for r in records], [verified], own)

    def test_a_failed_control_or_proxy_fails_the_check(self):
        def report(*probes, errors=()):
            return {"probes": [{"client": "cli", "probe": name, "verdict": verdict,
                                "message": "m"} for name, verdict in probes],
                    "errors": list(errors)}

        found = prime11.control_failures(
            report(("a", "DIFF"), ("b", "PASS"), ("c", "UNCOMPARED")),
            report(("a", "DIFF"), ("d", "FAIL"), errors=["cannot connect"]),
            report(errors=["stock proxy: cannot decode"]))
        self.assertEqual(found, [
            "check.py: stock proxy: cannot decode",
            "10.1.4 control of Marrow: cli a DIFF: m",
            "10.1.4 control of node 11: cli d FAIL: m",
            "10.1.4 control of node 11: cannot connect"])

    def test_differing_places_are_listed_once_per_kind_with_a_count(self):
        stock = {b"a": [1, 2], b"b": [1, 3], "likelihoods": [0] * 40}
        target = {b"a": [1, 5], b"b": [1, 6], "likelihoods": [0] * 39 + [1], b"c": 1}
        self.assertEqual(prime11.kinds(stock, target), [
            "${*}[*] x1 (0 | 1)", "${*}[1] x2 (2 | 5)", "${*} x1 (- | present)"])

    def test_a_handshake_differs_by_release_only_with_both_exact_offers(self):
        pinned = {*matrix.RELEASES["10.1.4"].versions, 23}

        def entry(name, version, offered):
            replies = {side: {"status": "ok",
                              "reply": matrix.handshake_bytes(versions, version, 3311).hex()}
                       for side, versions in (("reference", {23}), ("target", offered))}
            return {"name": name, "verdict": "differ", **replies}

        for name, version in (("v18", 18), ("v22", 22), ("query", None)):
            self.assertEqual(prime11.handshake(entry(name, version, pinned), 3311), "release")
            self.assertEqual(prime11.handshake(entry(name, version, pinned - {18}), 3311), "differ")


if __name__ == "__main__":
    unittest.main()
