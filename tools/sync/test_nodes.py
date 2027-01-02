"""A candidate's memory limit must be its own, never a cap that it shares:
python3 -m unittest discover -s tools/sync"""

import math
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import bench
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


    def test_a_missing_disk_sample_is_not_zero(self):
        (self.unit / "io.stat").write_text("")
        self.assertTrue(math.isnan(nodes.other_disk_bytes(self.unit, "no-such-disk")))

    def test_the_source_can_share_the_host_but_not_the_disk(self):
        lab = SimpleNamespace(unit=None, disk="8:0", source_disk="8:16", source_pid=os.getpid(),
                              remote=None, source_cpus=[0], plan={"cpus": [0]})
        sizes = {"8:0": 0, "8:16": 31000000}
        with patch.object(nodes, "other_disk_bytes", side_effect=lambda _, disk: sizes[disk]):
            values = bench.counters(lab)
        self.assertEqual((values["disk"], values["source_disk"]), (0, 31000000))


class TimedControl(unittest.TestCase):
    def observe(self, samples):
        """An answer can arrive after the cutoff even if the request started before it."""
        lab = object.__new__(bench.Lab)
        lab.end = {"block": 1000, "slot": 2000}
        lab.magic, lab.version, lab.headroom = 42, 20, False
        lab.plan = {"stall": 30, "timeout": 100}
        times = iter(samples)
        process = SimpleNamespace(now=0, check=lambda: None)
        process.elapsed = lambda: process.now

        def sample():
            process.now, block = next(times)
            return ((2 * block, bytes(32)), block)

        record = {"node": "dingo", "times": {}}
        with patch.object(bench.probe, "Watcher") as watcher, patch.object(bench.time, "sleep"):
            watcher.return_value.sample = sample
            full = bench.sync(lab, process, Path("."), record, 60)
        return full, record

    def test_stop_only_on_a_fresh_advance_after_the_cutoff(self):
        full, record = self.observe([(25, 10), (50, 20), (61, 25), (62, 25), (63, 26)])
        self.assertFalse(full)
        self.assertEqual(record["progress"][-1], [63, 52, 26])
        self.assertNotIn("tip_s", record["times"])

    def test_stall_is_not_a_lower_time_bound(self):
        with self.assertRaisesRegex(reference.Failure, "stalled"):
            self.observe([(25, 10), (50, 20), (61, 25), (92, 25)])


if __name__ == "__main__":
    unittest.main()
