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


def stopped(node, cutoff):
    """A control run that the harness stopped just after `cutoff` seconds."""
    value = run(node, cutoff)
    value["resources"].update(window_s=cutoff + 0.2, oom_kills=0)
    return {**value, "ok": False, "ready_lower_bound_s": cutoff, "checks": {}, "times": {"n2c_s": 1},
            "progress": [[cutoff - 1, 1, 1], [cutoff + 0.1, 2, 2]], "longest_stall_s": 1,
            "stop": {"status": -9}}


def document(seconds, network="vector-mainnet", rounds=3, names=NODES):
    order = report.orders(list(names), rounds)
    return {"network": network, "order": order, "state_check": "full", "tracing": "quiet",
            "nodes": dict.fromkeys(names, {}),
            "source": {"tip": {"era": "Conway", "slot": 100, "block": 100}},
            "limits": {"candidate_cpus": [0], "source_cpus": [1], "filesystem": "ext4",
                       "memory_bytes": 16 << 30},
            "runs": [run(node, seconds[node]) for row in order for node in row],
            "chunks": 1, "work": {}, "void": [], "notes": []}  # for report.render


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

    def test_a_control_that_is_missing_or_never_finished_is_not_a_win(self):
        for control in report.CONTROLS:
            others = tuple(node for node in NODES if node != control)
            absent = document(self.seconds, names=others, rounds=4)
            broken = document(self.seconds)
            broken["runs"] = [run(control, 0, ok=False) if r["node"] == control else r
                              for r in broken["runs"]]
            for value, reason in ((absent, "was not run"), (broken, "is incomplete")):
                with self.subTest(control=control, reason=reason):
                    verdict = gate(value)
                    self.assertEqual(verdict["verdict"], "unproven")
                    self.assertIn(f"control {control} {reason}", "\n".join(verdict["reasons"]))

    def test_marrow_can_still_fail_against_the_one_control_that_works(self):
        for marrow in (run("marrow", 1200.0), run("marrow", 0, ok=False)):
            value = document(self.seconds)  # cardano-node takes 900 s, Dingo never finishes
            value["runs"] = [run("dingo", 0, ok=False) if r["node"] == "dingo" else
                             marrow if r["node"] == "marrow" else r for r in value["runs"]]
            self.assertEqual(gate(value)["verdict"], "fail", marrow)

    def test_a_tie_with_either_control_is_not_faster(self):
        for control in report.CONTROLS:
            seconds = {"cardano-node": 900.0, "dingo": 900.0, "marrow": 600.0, control: 600.0}
            with self.subTest(control=control):
                verdict = gate(document(seconds, "vector-testnet"))
                self.assertEqual(verdict["verdict"], "fail")
                self.assertIn(f"not faster than {control}", "\n".join(verdict["reasons"]))
                seconds["marrow"] = 599.999
                self.assertEqual(gate(document(seconds, "vector-testnet"))["verdict"], "pass")
        # Exactly 1.5 times as fast meets the Vector mainnet target.
        self.assertEqual(gate(document({**self.seconds, "marrow": 400.0}))["verdict"], "pass")
        self.assertEqual(gate(document({**self.seconds, "marrow": 400.001}))["verdict"], "fail")

    def early_stops(self, dingo):
        """Prime testnet where Marrow needs 300 s, cardano-node 900 s and the runs of Dingo end
        as `dingo`, in turn: a time, or None for a stop at 300 s."""
        value = document({"cardano-node": 900.0, "dingo": 600.0, "marrow": 300.0}, "prime-testnet")
        value["limits"].update(stop_slower=True, timeout_s=900, stall_s=30)
        turns = iter(dingo)
        for index, row in enumerate(value["runs"]):
            if row["node"] == "dingo":
                seconds = next(turns)
                value["runs"][index] = stopped("dingo", 300) if seconds is None else run("dingo", seconds)
        return value

    def test_a_bound_above_marrow_shows_a_faster_marrow(self):
        # Two of the three Dingo runs took longer than Marrow, so its median did too.
        verdict = gate(self.early_stops([600.0, None, None]))
        self.assertEqual((verdict["verdict"], verdict["ratio_upper_bound"]), ("pass", 1.0),
                         verdict["reasons"])
        # The median may be the full run that only equals Marrow.
        verdict = gate(self.early_stops([300.0, 200.0, None]))
        self.assertEqual(verdict["verdict"], "unproven")
        self.assertIn("does not prove that marrow is faster than dingo", verdict["reasons"][0])

    def test_a_median_is_above_its_bound_only_if_a_stopped_run_can_be_the_middle(self):
        for full, bounds, above in (([600], [300, 300], True),
                                    ([200, 300], [300], False),  # the stopped run may be slowest
                                    ([200, 300], [300, 300], True),  # one of two middle runs
                                    ([200, 300, 300], [300], False)):
            with self.subTest(full=full, bounds=bounds):
                runs = [run("dingo", t) for t in full] + [stopped("dingo", t) for t in bounds]
                entry = report.summarize("dingo", runs)
                self.assertEqual((entry["median_lower_bound_s"], entry["median_above_bound"]),
                                 (300, above))

    def test_a_node_with_stopped_runs_has_no_tip_or_ready_median(self):
        value = self.early_stops([600.0, None, None])  # one full run of Dingo
        control = gate(value)["controls"]["dingo"]
        entry = value["summary"]["dingo"]
        for counted in (entry, control):
            self.assertEqual([counted[key] for key in ("runs", "ok", "stopped")], [3, 1, 2])
        self.assertFalse({"ready_s", "tip_s"} & entry.keys(), entry)
        self.assertEqual(entry["cpu_s"]["values"], [1.0])  # of the full run only
        row = next(line for line in report.render(value).splitlines() if line.startswith("dingo "))
        self.assertNotIn("600.00", row)  # the tip time of one full run is not that of Dingo

    def test_failed_runs_show_their_failure_and_no_time(self):
        value = document(self.seconds)
        index = next(i for i, r in enumerate(value["runs"]) if r["node"] == "marrow")
        value["runs"][index] = run("marrow", 0, ok=False)  # no times at all
        value["runs"][index]["resources"] = {"host_foreign_cpu_fraction": 0.4}
        late = {**run("marrow", 300.0), "ok": False, "failure": "state differs"}  # after a full sync
        late["times"]["recovered_s"] = 1.0
        value["void"] = [{**failed, "void": ["busy"]} for failed in (run("marrow", 0, ok=False), late)]
        gate(value)
        lines = report.render(value).splitlines()
        [failure] = [line for line in lines if line.startswith("failed:")]
        self.assertIn("other work used", failure)  # the try that counts was not on quiet hosts
        voids = [line for line in lines if line.startswith("void:")]
        self.assertEqual(len(voids), 2)
        self.assertNotIn("ready in", " ".join(voids))

    def test_a_busy_last_try_or_a_failed_state_check_cannot_prove_a_speed_result(self):
        value = document(self.seconds)
        busy = next(r for r in value["runs"] if r["node"] == "marrow")
        busy.update(ok=False, failure="stalled", times={})
        busy["resources"]["foreign_cpu_fraction"] = 0.8
        self.assertEqual(gate(value)["verdict"], "unproven")
        repeat = document(self.seconds)
        repeat["void"] = [{**busy, "void": report.disturbance(busy)}]
        self.assertEqual(gate(repeat)["verdict"], "pass")
        repeat["void"][0].update(times={"ready_s": 100, "recovered_s": 1}, failure="state differs")
        verdict = gate(repeat)
        self.assertEqual(verdict["verdict"], "unproven")
        self.assertIn("state differs", " ".join(verdict["reasons"]))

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
        failed = {**run("marrow", 300.0), "ok": False, "failure": "stalled"}
        for first in (run("marrow", 9000.0), failed, run("marrow", 0, ok=False)):  # last: no readings
            self.assertEqual(self.measure([first, run("marrow", 300.0)], 3), (first, []))

    def test_a_disturbed_failure_is_measured_again_and_kept(self):
        first, last = ({**self.shared(ready), "ok": False, "failure": "stalled"}
                       for ready in (100.0, 200.0))
        quiet = run("marrow", 300.0)
        self.assertEqual(self.measure([first, quiet], 3), (quiet, [first]))
        self.assertEqual(self.measure([first, last], 1), (last, [first]))  # the last try counts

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
