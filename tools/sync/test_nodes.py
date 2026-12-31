"""A candidate's memory limit must be its own, never a cap that it shares:
python3 -m unittest discover -s tools/sync"""

import tempfile
import unittest
from pathlib import Path

from bench import nodes, reference

GIB = 1 << 30


class DelegatedUnit(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.slice = Path(temporary.name) / "user-1500.slice"
        self.unit = self.slice / "sync.service"
        self.harness = self.unit / "harness"
        self.harness.mkdir(parents=True)
        (self.harness / "memory.swap.max").write_text("max\n")
        (self.slice / "memory.max").write_text(f"{48 * GIB}\n")
        (self.unit / "memory.max").write_text("max\n")

    def test_a_subgroup_of_a_service_gets_cgroups_beside_it(self):
        self.assertEqual(nodes.delegated_unit(self.harness, 16 * GIB), self.unit)
        self.assertEqual((self.unit / "cgroup.subtree_control").read_text(), "+memory")

    def test_a_shared_cap_is_not_the_candidates_limit(self):
        for group, name, gib in ((self.unit, "memory.max", 16), (self.unit, "memory.high", 12),
                                 (self.slice, "memory.max", 8)):
            cap = group / name
            before = cap.read_text() if cap.exists() else None
            cap.write_text(f"{gib * GIB}\n")
            with self.subTest(cap=f"{group.name}/{name}"), self.assertRaises(reference.Failure):
                nodes.delegated_unit(self.harness, 16 * GIB)
            cap.unlink() if before is None else cap.write_text(before)
        self.assertFalse((self.unit / "cgroup.subtree_control").exists())

    def test_the_harness_needs_a_subgroup_of_its_own(self):
        with self.assertRaises(reference.Failure):
            nodes.delegated_unit(self.unit, 16 * GIB)

    def test_a_login_session_does_not_hold_only_the_lab(self):
        for own, unit in ((self.harness, self.unit), (self.unit, self.unit),
                          (self.slice / "session-4.scope", None)):
            self.assertEqual(nodes.lab_unit(own), unit)


if __name__ == "__main__":
    unittest.main()
