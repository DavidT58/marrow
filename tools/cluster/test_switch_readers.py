"""Tests of switch_readers.py: python3 -m unittest discover -s tools/cluster"""
import unittest

import switch_readers

# An older chain, the first branch and two prefixes of the replacement.
TRUTHS = {"tip": ["old", "near", "far2", "far3"]}


def read(sent, received, value, outcome="ok"):
    return ["client", "tip", sent, received, outcome, value]


class VerdictsTest(unittest.TestCase):
    def verdicts(self, records, **kwargs):
        counts, bad = switch_readers.verdicts(records, TRUTHS, 1, **kwargs)
        return counts, [(entry["read"], entry["answer"]) for entry in bad]

    def test_only_a_read_that_began_after_an_answer_must_not_be_older(self):
        counts, bad = self.verdicts([
            read(1.0, 5.0, "near"),  # overlaps the next read
            read(2.0, 3.0, "far3"),
            read(4.0, 4.5, "near"),  # began after far3 was received
            read(6.0, 6.5, "old"),
            read(7.0, 7.5, "half of each"),
        ])
        self.assertEqual(bad, [("stale", "near"), ("stale", "old"), ("mixed", "half of each")])
        self.assertEqual((counts["accepted"], counts["stale"], counts["mixed"]), (2, 2, 1))

    def test_the_switch_ends_the_first_branch_and_only_a_stop_excuses_silence(self):
        counts, bad = self.verdicts([
            read(1.0, 1.1, "near"),
            read(2.0, 2.1, "near"),  # after the switch at 1.5
            read(3.0, 3.1, "far2"),
            read(4.0, 4.1, "refused", "failed"),  # while the node was down
            read(8.0, 8.1, "refused", "failed"),
            read(9.0, 9.1, None, "unavailable"),
            ["client", None, 9.5, 9.5, "missed", 3],
        ], switched=1.5, down=(3.5, 5.0))
        self.assertEqual(bad, [("stale", "near"), ("failed", "refused")])
        self.assertEqual(counts, {
            "sent": 6, "accepted": 2, "first branch": 1, "replacement": 1, "either": 0,
            "stale": 1, "mixed": 0, "unavailable": 2, "failed": 1, "missed": 3})

    def test_the_connection_that_a_stop_closed_fails_one_read_of_its_client(self):
        counts, bad = self.verdicts([
            read(1.0, 1.1, "near"),
            read(6.0, 6.1, "closed", "failed"),  # the first one after a stop from 3.5 to 5.0
            read(7.0, 7.1, "closed again", "failed"),
        ], down=(3.5, 5.0))
        self.assertEqual(bad, [("failed", "closed again")])
        self.assertEqual((counts["unavailable"], counts["failed"]), (1, 1))


if __name__ == "__main__":
    unittest.main()
