"""Check the turn counts of the paced windows and of the whole relay run."""
import unittest

import epoch_tip


def sample(count, slow=0, peak=0.05):
    return {"marrow_tip_turns_total": str(count), "marrow_tip_turns_over_50ms_total": str(slow),
            "marrow_max_tip_turn_seconds": str(peak)}


class TipTurns(unittest.TestCase):
    def test_a_slow_turn_after_the_last_window_counts_against_the_run(self):
        windows = [{"before": sample(2), "after": sample(6)}]
        result = epoch_tip.tip_turns(windows, sample(8, 1, 0.050000001))
        self.assertEqual(result["windows"], [{"turns": 4, "over_50ms": 0}])
        self.assertEqual(result["outside_over_50ms"], 1)
        self.assertEqual(result["over_50ms"], 1)

    def test_a_peak_before_the_window_does_not_hide_a_shorter_overrun(self):
        windows = [{"before": sample(10, 1, 0.4), "after": sample(20, 2, 0.4)},
                   {"before": sample(35, 3, 0.4), "after": sample(49, 3, 0.4)}]
        result = epoch_tip.tip_turns(windows, sample(50, 3, 0.4))
        self.assertEqual(result["outside_over_50ms"], 2)
        self.assertEqual(result["windows"], [{"turns": 10, "over_50ms": 1}, {"turns": 14, "over_50ms": 0}])

    def test_serve_labels_distinguish_two_networks(self):
        def scrape(count, network="vector-mainnet"):
            return {key + f'{{chain="cardano",network="{network}"}}': value
                    for key, value in sample(count).items()}

        windows = [{"before": scrape(20), "after": scrape(30)}]
        self.assertEqual(epoch_tip.tip_turns(windows, scrape(40))["windows"][0]["turns"], 10)
        for last in ({}, scrape(40, "preprod"), scrape(40) | scrape(40, "preprod")):
            with self.subTest(last=last), self.assertRaises(epoch_tip.reference.Failure):
                epoch_tip.tip_turns(windows, last)

    def test_a_reset_an_idle_window_or_an_inconsistent_peak_is_not_a_pass(self):
        for after in [sample(2), sample(3), sample(4, 0, 0.051), sample(5, 1, 0.05), sample(6, 0, 'nan')]:
            with self.subTest(after=after), self.assertRaises(epoch_tip.reference.Failure):
                epoch_tip.tip_turns([{"before": sample(3), "after": after}], sample(10, 1, 0.1))


if __name__ == "__main__":
    unittest.main()
