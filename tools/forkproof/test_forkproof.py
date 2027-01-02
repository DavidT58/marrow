"""Private fork schedules. Run with python3 -m unittest discover -s tools/forkproof."""
import unittest

import forkproof


class Cut(unittest.TestCase):
    def test_next_epoch_must_reach_depth_plus_one_inside_the_forecast(self):
        # A six-block branch over slot 420. The forecast starts at the last common
        # block, slot 408, not at the cut or at the epoch boundary.
        near = [408, 411, 412, 413, 417, 418, 422]
        far = [411, 412, 417, 423, 425, 436]
        for seventh, expected in ((444, None), (438, None), (437, 409)):
            with self.subTest(seventh=seventh):
                cut = forkproof.best_cut(near, far + [seventh], first=409, depth=6, limit=420, horizon=30)
                self.assertEqual(cut, expected)

    def test_the_cut_must_be_empty_and_leave_a_block_before_the_window(self):
        near = [188, 197, 198, 199, 212, 216, 225]
        far = [191, 194, 196, 198, 201, 202, 209]
        self.assertEqual(forkproof.best_cut(near, far, 188, 6, 200, 30), 189)
        self.assertIsNone(forkproof.best_cut(near, far, 199, 6, 200, 30))


if __name__ == "__main__":
    unittest.main()
