"""The gate must not be awarded on partial or unmatched evidence:
python3 -m unittest discover -s tools/sync"""

import unittest

import report

NODES = ("cardano-node", "dingo", "marrow")


def run(node, ready, ok=True):
    if not ok:
        return {"sequence": 0, "node": node, "ok": False, "failure": "stalled", "times": {},
                "resources": {}}
    return {"sequence": 0, "node": node, "ok": True,
            "times": {"ready_s": ready, "tip_s": ready},
            "resources": {"cpu_s": 1.0, "rss_peak_bytes": 1, "written_bytes": 1,
                          "data_bytes": 1, "memory_limit": True, "source_cpu_fraction": 0.1,
                          "memory_max_bytes": 16 << 30, "swap_max_bytes": 0,
                          "cpus_allowed": "0", "source_busy_fraction": 0.1,
                          "foreign_cpu_fraction": 0.02, "host_foreign_cpu_fraction": 0.01,
                          "source_host_foreign_cpu_fraction": 0.01, "foreign_disk_mb_s": 0.2,
                          "source_foreign_disk_mb_s": 0.1}}


def document(seconds, network="vector-mainnet", rounds=3, names=NODES):
    order = report.orders(list(names), rounds)
    return {"network": network, "order": order, "state_check": "full", "tracing": "quiet",
            "nodes": dict.fromkeys(names, {}), "source": {"tip": {"era": "Conway"}},
            "limits": {"candidate_cpus": [0], "source_cpus": [1], "filesystem": "ext4",
                       "memory_bytes": 16 << 30},
            "runs": [run(node, seconds[node]) for row in order for node in row]}


def gate(value, planned=None):
    planned = len(value["runs"]) if planned is None else planned
    return report.evaluate(value, planned)["lab_gate"]


class Gate(unittest.TestCase):
    seconds = {"cardano-node": 900.0, "dingo": 600.0, "marrow": 300.0}

    def test_threshold_of_the_network_against_the_faster_control(self):
        verdict = gate(document(self.seconds))
        self.assertEqual((verdict["verdict"], verdict["control"], verdict["ratio"]),
                         ("pass", "dingo", 0.5))
        slower = {**self.seconds, "marrow": 480.0}  # 0.8 of Dingo
        self.assertEqual(gate(document(slower))["verdict"], "fail")
        self.assertEqual(gate(document(slower, "vector-testnet"))["verdict"], "pass")

    def test_only_repeats_with_a_marrow_time_have_a_cutoff(self):
        value = document(self.seconds)
        first = value["runs"][:3]  # cardano-node, Dingo, Marrow
        self.assertIsNone(report.stop_after(value, "dingo", first))
        value["limits"]["stop_slower"] = True
        self.assertIsNone(report.stop_after(value, "dingo", first[:2]))
        self.assertIsNone(report.stop_after(value, "cardano-node", first[1:]))
        self.assertIsNone(report.stop_after(value, "marrow", first))
        self.assertEqual(report.stop_after(value, "dingo", first), 450)
        first.append(run("marrow", 301))
        self.assertEqual(report.stop_after(value, "cardano-node", first), 452)
        value["network"] = "prime-testnet"
        self.assertEqual(report.stop_after(value, "dingo", first), 301)
        self.assertEqual(report.stop_after(value, "dingo", [first[1], run("marrow", 2)]), 60)

    def test_partial_runs_never_pass(self):
        for node in NODES:  # one failed run of any node
            value = document(self.seconds)
            last = max(i for i, r in enumerate(value["runs"]) if r["node"] == node)
            value["runs"][last] = run(node, 0, ok=False)
            self.assertNotEqual(gate(value)["verdict"], "pass", node)
            self.assertFalse(value["complete"])
        interrupted = document(self.seconds)
        planned = len(interrupted["runs"])
        del interrupted["runs"][-1]
        self.assertEqual(gate(interrupted, planned)["verdict"], "unproven")
        self.assertFalse(interrupted["complete"])

    def test_a_failed_marrow_run_fails(self):
        value = document(self.seconds)
        index = next(i for i, r in enumerate(value["runs"]) if r["node"] == "marrow")
        value["runs"][index] = run("marrow", 0, ok=False)
        self.assertEqual(gate(value)["verdict"], "fail")

    def test_missing_control_is_unproven_and_a_broken_one_is_excluded(self):
        names = ("cardano-node", "marrow")
        self.assertEqual(gate(document(self.seconds, names=names, rounds=4))["verdict"],
                         "unproven")
        value = document(self.seconds)
        value["runs"] = [run("dingo", 0, ok=False) if r["node"] == "dingo" else r
                         for r in value["runs"]]
        verdict = gate(value)
        self.assertEqual((verdict["control"], verdict["controls"]["dingo"]["eligible"]),
                         ("cardano-node", False))
        self.assertEqual(verdict["verdict"], "pass")

    def test_source_cores_on_another_machine_require_a_real_session(self):
        value = document(self.seconds)
        value["limits"].update(link="wireguard", source_cpus=[0], harness_cpus=[1])
        value["source"]["host"] = {"cpus": 2}
        self.assertEqual(gate(value)["verdict"], "unproven")
        for row in value["runs"]:
            row["resources"]["remote_sessions"] = 1
        self.assertEqual(gate(value)["verdict"], "pass")
        value["runs"][0]["resources"]["source_busy_fraction"] = 0.99
        self.assertEqual(gate(value)["verdict"], "unproven")
        value["runs"][0]["resources"]["source_busy_fraction"] = 0.1
        value["limits"]["harness_cpus"] = [0]
        self.assertEqual(gate(value)["verdict"], "unproven")

    def test_unmatched_conditions_are_unproven(self):
        def busy(value):
            value["runs"][0]["resources"]["source_cpu_fraction"] = 0.95

        def unlimited(value):
            value["runs"][0]["resources"]["memory_limit"] = False

        def shared(value):
            value["limits"]["source_cpus"] = [0]

        def two_rounds(value):
            value.update(document(self.seconds, rounds=2))

        def traced(value):
            value["tracing"] = "pinned"

        def short(value):
            value.update(document(dict.fromkeys(NODES, 10.0)))

        for change in (busy, unlimited, shared, two_rounds, traced, short):
            value = document(self.seconds)
            change(value)
            self.assertEqual(gate(value)["verdict"], "unproven", change.__name__)

    def test_other_work_on_either_host_is_measured_and_small(self):
        for key, (most, _) in report.QUIET.items():
            for value, verdict in ((most, "pass"), (most * 1.1, "unproven"), (None, "unproven")):
                with self.subTest(key=key, value=value):
                    measured = document(self.seconds)
                    measured["runs"][4]["resources"][key] = value
                    self.assertEqual(gate(measured)["verdict"], verdict)

    def test_measurements_must_cover_both_cpu_sets(self):
        value = document(self.seconds)
        value["limits"].update(candidate_cpus=[0, 8, 1, 9], source_cpus=[2, 3])
        for row in value["runs"]:
            row["resources"]["cpus_allowed"] = "0-1,8-9"
        self.assertEqual(gate(value)["verdict"], "pass")
        resources = value["runs"][0]["resources"]
        resources["cpus_allowed"] = "0-1"
        self.assertEqual(gate(value)["verdict"], "unproven")
        resources["cpus_allowed"] = "0-1,8-9"
        del resources["source_busy_fraction"]
        self.assertEqual(gate(value)["verdict"], "unproven")

    def test_equal_memory_and_no_swap_are_observed_not_just_requested(self):
        for key, wrong in (("memory_max_bytes", 32 << 30), ("swap_max_bytes", 1 << 30)):
            value = document(self.seconds)
            resources = value["runs"][1]["resources"]
            resources[key] = wrong
            self.assertEqual(gate(value)["verdict"], "unproven")
            del resources[key]
            self.assertEqual(gate(value)["verdict"], "unproven")


class Void(unittest.TestCase):
    """Only other work on the hosts gives a run a new try, never its result."""

    def measure(self, tries, retries):
        """(the run that counts, the void ones) when the runs end as `tries`, in turn."""
        void, left = [], iter(tries)
        return report.settled(lambda: next(left), retries, lambda run, why: void.append(run)), void

    def shared(self, ready):
        value = run("marrow", ready)
        value["resources"]["host_foreign_cpu_fraction"] = 0.4
        return value

    def test_a_disturbed_run_is_measured_again_even_when_it_was_fast(self):
        fast, quiet = self.shared(100.0), run("marrow", 300.0)
        self.assertEqual(self.measure([fast, quiet], 3), (quiet, [fast]))

    def test_a_stopped_repeat_is_still_void_on_a_busy_source_disk(self):
        stopped = {"node": "dingo", "ok": False, "ready_lower_bound_s": 450,
                   "resources": {"source_foreign_disk_mb_s": 20.01}}
        full = run("dingo", 420)
        self.assertEqual(self.measure([stopped, full], 1), (full, [stopped]))

    def test_a_slow_or_failed_run_on_quiet_hosts_counts(self):
        for first in (run("marrow", 9000.0), run("marrow", 0, ok=False)):
            self.assertEqual(self.measure([first, run("marrow", 300.0)], 3), (first, []))

    def test_the_last_try_counts_and_still_shows_its_disturbance(self):
        tries = [self.shared(seconds) for seconds in (100.0, 200.0, 300.0)]
        last, void = self.measure(tries, 2)
        self.assertEqual((last, void), (tries[2], tries[:2]))
        self.assertTrue(report.disturbance(last))


class Order(unittest.TestCase):
    def test_williams_design(self):
        for names in (["a", "b"], ["a", "b", "c"]):
            rows = report.orders(names, 2 * len(names))
            self.assertTrue(report.balanced(rows, names))
            followers = [(row[i], row[i + 1]) for row in rows
                         for i in range(len(names) - 1)]
            self.assertEqual(len({followers.count(pair) for pair in set(followers)}), 1)


if __name__ == "__main__":
    unittest.main()
