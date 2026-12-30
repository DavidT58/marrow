"""Tests of compare.py: python3 -m unittest discover -s tools/dingowire"""
import unittest

import compare


def ok(*parts, complete=True):
    return compare.Answer("ok", tuple(bytes.fromhex(p) for p in parts), complete)


CLOSED = compare.Answer("closed")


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


if __name__ == "__main__":
    unittest.main()
