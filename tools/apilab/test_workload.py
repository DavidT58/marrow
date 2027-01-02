"""The gate must not be awarded on wrong, fast-failing or incomparable answers:
python3 -m unittest discover -s tools/apilab"""
import base64
import hashlib
import http.server
import itertools
import json
import math
import os
from pathlib import Path
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

import workload

CLI = Path(__file__).resolve().parent / "workload.py"
HASH = "ab" * 32
POINT = {"slot": 1000, "id": HASH, "height": 7}
QUIET = {"foreign_cpu_fraction": 0.01, "host_foreign_cpu_fraction": 0.01, "foreign_disk_mb_s": 0.2}
# Each kind of other work: its limit, a value just above it, how that reads, what lacks.
LIMITS = (
    ("foreign_cpu_fraction", 0.05, 0.051, "5.1% of the server CPUs", "competing CPU use"),
    ("host_foreign_cpu_fraction", 0.05, 0.051, "5.1% of all CPUs of the host",
     "other CPU use on the host"),
    ("foreign_disk_mb_s", 20, 20.1, "20.1 MB/s of the server's disk", "other disk work"))


def run_of(name, turn, target, latency, **changes):
    ok = sum(value >= 0 for value in latency)
    return {"workload": name, "round": turn, "target": target, "rate": 100, "count": len(latency),
            "latency_us": latency, "outcomes": {"ok": ok}, "lag_p99_ms": 0.1, "client_cpu": 0.1,
            "cpu_s": None, "process_lost": False, **QUIET, **changes}


def limit_of(name, turn, target, highest, lowest):
    return {"workload": name, "round": turn, "target": target, "highest_pass": highest,
            "lowest_fail": lowest, "sustained_rps": float(highest or 0),
            "steps": [{"count": 1000, "outcomes": {"ok": 1000}, **QUIET}]}


def report(marrow=1000, dingo=2000, marrow_limit=(300, 320), dingo_limit=(200, 210), rounds=4):
    """A complete measurement: latencies in microseconds, one value or a list of samples."""
    samples = {target: value if isinstance(value, list) else [value] * 100
               for target, value in (("marrow", marrow), ("dingo", dingo))}
    limits = {"marrow": marrow_limit, "dingo": dingo_limit}
    spec = {"mix": ["a", "b"], "replayed": ["a", "b"], "warmup": 0, "ladder": [100],
            "resolution": 1.1, "limits": {"p95_ms": 50, "p99_ms": 100, "error_ratio": 0.0}}
    parts = [(name, turn, target) for name in workload.CLASSES for turn in range(rounds)
             for target in workload.TARGETS]
    return {
        "schema": workload.REPORT_SCHEMA,
        "manifest": {"sha256": "0" * 64, "api": "blockfrost", "network": "vector-mainnet", "point": POINT},
        "targets": {name: {"cpus": [0, 1]} for name in workload.TARGETS},
        "host": {"cpus": [2, 3]},
        "load": {"transport": "http", "persistent": True, "acquire": False, "concurrency": 4,
                 "rounds": rounds, "max_lag_ms": 5},
        "workloads": {name: dict(spec) for name in workload.CLASSES},
        "point_mismatches": [], "excluded": {},
        "preflight": {name: {target: {"outcome": "ok", "status": "200"}
                             for target in workload.TARGETS} for name in ("a", "b")},
        "latency_runs": [run_of(name, turn, target, samples[target])
                         for name, turn, target in parts],
        "ladders": [limit_of(name, turn, target, *limits[target])
                    for name, turn, target in parts],
    }


class Scores(unittest.TestCase):
    def assertVerdict(self, measured, verdict, reason=""):
        grade = workload.grade(measured)
        self.assertEqual(grade["verdict"], verdict, grade["reasons"])
        if reason:
            self.assertIn(reason, "\n".join(grade["reasons"]))
        return grade

    def test_faster_and_correct_passes(self):
        common = self.assertVerdict(report(), "pass")["workloads"]["common"]
        self.assertEqual((common["p95_ratio"], common["p99_ratio"]), (0.5, 0.5))
        self.assertEqual(common["sustained_ratio"], 1.5)

    def test_fast_errors_earn_no_credit(self):
        grade = self.assertVerdict(report(marrow=[-1] * 6 + [10] * 94), "fail",
                                   "6 of 100 requests had no correct answer")
        self.assertIsNone(grade["workloads"]["common"]["p95_ms"]["marrow"]["median"])

    def test_latency_gates(self):
        self.assertVerdict(report(marrow=1700), "fail", "p95 is 0.850")
        tail = [500] * 98 + [3000] * 2
        self.assertVerdict(report(marrow=tail), "fail", "p99 regression")

    def test_a_failing_reference_gets_no_ratio(self):
        grade = self.assertVerdict(report(dingo=[-1] * 6 + [2000] * 94), "unproven",
                                   "dingo: 6 of 100")
        self.assertIsNone(grade["workloads"]["large"]["p95_ratio"])

    def test_a_nonfinite_reference_percentile_cannot_hide_slow_responses(self):
        for errors in (2, 6):
            measured = report(marrow=10_000, dingo=[-1] * errors + [2000] * (100 - errors))
            for spec in measured["workloads"].values():
                spec["limits"]["error_ratio"] = 0.1
            common = self.assertVerdict(measured, "unproven", "finite positive p99")["workloads"]["common"]
            self.assertIsNone(common["p95_ratio"])

    def test_bad_data_or_a_restart_above_capacity_invalidates_a_search(self):
        for target, verdict in (("marrow", "fail"), ("dingo", "unproven")):
            for problem in ("wrong", "protocol", "unavailable", "status", "restart"):
                with self.subTest(target=target, problem=problem):
                    measured = report()
                    entry = next(item for item in measured["ladders"] if item["target"] == target)
                    last = dict(entry["steps"][0], verdict="fail", rate=entry["lowest_fail"])
                    if problem == "restart":
                        last["process_lost"] = True
                    else:
                        last["outcomes"] = {"ok": 999, problem: 1}
                    entry["steps"].append(last)
                    result = self.assertVerdict(measured, verdict, "throughput search")["workloads"]["common"]
                    self.assertIsNone(result["sustained_ratio"])
                    self.assertIsNone(result["p95_ratio"])

    def test_a_busy_reply_can_bound_the_rate_but_never_counts_as_a_success(self):
        measured = report()
        entry = measured["ladders"][0]
        entry["steps"].append(dict(entry["steps"][0], verdict="fail", rate=entry["lowest_fail"],
                                   outcomes={"ok": 999, "busy": 1}))
        self.assertVerdict(measured, "pass")
        run = measured["latency_runs"][0]
        run.update(outcomes={"ok": 99, "busy": 1}, latency_us=[-1] + [1000] * 99)
        self.assertVerdict(measured, "fail", "1 of 100 requests had no correct answer")

    def test_one_wrong_value_is_not_a_permitted_timeout(self):
        measured = report()
        measured["workloads"]["common"]["limits"]["error_ratio"] = 0.01
        run = measured["latency_runs"][0]
        run.update(outcomes={"ok": 99, "wrong": 1}, latency_us=[-1] + [1000] * 99)
        self.assertVerdict(measured, "fail", "incorrect replies")

    def test_throughput_needs_bounded_limits(self):
        for marrow, dingo, verdict in (
                ((220, 230), (200, 210), "fail"),  # 1.1 times
                ((238, 245), (200, 210), "unproven"),  # the next rate could cross 1.20
                ((245, 255), (200, 210), "unproven"),  # the control could be faster
                ((300, None), (200, 210), "pass"),  # at least 1.5 times
                ((220, None), (200, 210), "unproven"),  # marrow's limit not reached
                ((300, 320), (200, None), "unproven"),  # dingo never failed
                ((300, 320), (100, 210), "unproven"),  # dingo's limit too coarse
                ((None, 100), (200, 210), "fail")):
            with self.subTest(marrow=marrow, dingo=dingo):
                self.assertVerdict(report(marrow_limit=marrow, dingo_limit=dingo), verdict)
        # A marrow that never failed gives only a lower bound of the ratio.
        measured = report(marrow_limit=(300, None))
        self.assertIn(">=1.500", workload.render({**measured, "grade": workload.grade(measured)}))

    def test_untrusted_or_missing_evidence_is_unproven(self):
        def mismatch(measured):
            measured["point_mismatches"] = [
                {"when": "after", "target": "dingo", "moved": True, "reason": "another tip"}]

        def busy_client(measured):
            measured["latency_runs"][0]["client_cpu"] = 0.95

        def late_client(measured):
            measured["latency_runs"][0]["lag_p99_ms"] = 6

        def few_samples(measured):
            measured["latency_runs"][0].update(count=99, latency_us=[1000] * 99)

        def lost_run(measured):
            del measured["latency_runs"][1]

        def restarted_reference(measured):
            measured["latency_runs"][1]["process_lost"] = True

        def common_only(measured):
            del measured["workloads"]["large"]

        for change in (mismatch, busy_client, late_client, few_samples, lost_run,
                       restarted_reference, common_only):
            with self.subTest(change.__name__):
                measured = report()
                change(measured)
                self.assertVerdict(measured, "unproven")
        # Slow figures from too few rounds, a moved chain or a slow client are not a failure.
        self.assertVerdict(report(marrow=1700, rounds=2), "unproven", "p95 is 0.850")
        measured = report(marrow=1700)
        mismatch(measured)
        self.assertVerdict(measured, "unproven", "point mismatch")
        measured = report(marrow=[-1] * 100)
        for run in measured["latency_runs"]:
            run["client_cpu"] = 0.95
        self.assertVerdict(measured, "unproven", "the load generator was the limit")
        # A server that stops answering fails; it did not move the point.
        measured = report(marrow=[-1] * 100)
        measured["point_mismatches"] = [
            {"when": "after", "target": "marrow", "moved": False, "reason": "no tip: refused"}]
        self.assertVerdict(measured, "fail", "no tip (after, marrow)")

    def test_wrong_marrow_fails_and_excluded_requests_get_no_ratio(self):
        measured = report()
        measured["preflight"]["a"]["marrow"] = {"outcome": "wrong", "status": "200"}
        self.assertVerdict(measured, "fail", "marrow answers a wrongly")
        measured = report()
        measured["preflight"]["b"]["dingo"] = {"outcome": "unavailable", "status": "404"}
        measured["excluded"] = {"b": "dingo unavailable (404)"}
        for spec in measured["workloads"].values():
            spec["replayed"] = ["a"]
        common = self.assertVerdict(measured, "pass")["workloads"]["common"]
        self.assertEqual((common["replayed"], common["mix"]), (1, 2))
        self.assertIn("no ratio for b", workload.render({**measured,
                                                         "grade": workload.grade(measured)}))

    def test_other_work_in_a_rate_step_or_a_latency_run_prevents_a_pass(self):
        for key, limit, above, reason, lacking in LIMITS:
            for window in ("latency run", "rate step"):
                measured = report()
                run = (measured["latency_runs"][1] if window == "latency run"
                       else measured["ladders"][0]["steps"][0])
                missing = f"missing measurements of {lacking}"
                for value, verdict, text in (
                        (limit, "pass", ""), (above, "unproven", reason),
                        (None, "unproven", missing), (math.nan, "unproven", missing),
                        (-0.5, "unproven", missing), ("absent", "unproven", missing)):
                    with self.subTest(key=key, window=window, value=value):
                        run[key] = value
                        if value == "absent":
                            del run[key]
                        self.assertVerdict(measured, verdict, text)
        measured["preflight"]["b"]["marrow"]["outcome"] = "wrong"
        self.assertVerdict(measured, "fail", "marrow answers b wrongly")

    def test_a_wrong_answer_in_a_void_try_still_fails(self):
        measured = report()
        void = {"workload": "common", "round": 0, "target": "marrow", "rate": 100, "count": 100,
                "outcomes": {"ok": 100}, "statuses": {"200": 100}, "process_lost": False,
                "foreign_cpu_fraction": 0.4}
        measured["void"] = [void]
        self.assertVerdict(measured, "pass")
        void["outcomes"] = {"ok": 99, "wrong": 1}
        self.assertVerdict(measured, "fail", "1 incorrect replies")
        void.update(outcomes={"ok": 100}, process_lost=True)
        self.assertVerdict(measured, "fail", "exited or restarted")

    def test_unfair_timings_cannot_establish_a_speed_failure_either(self):
        for fault in ("shared", "unequal", "unknown", "missing", "contention", "host", "disk",
                      "testnet"):
            with self.subTest(fault=fault):
                measured = report(marrow=1700, marrow_limit=(220, 230))
                if fault == "shared":
                    measured["host"]["cpus"] = [0]
                elif fault == "unequal":
                    measured["targets"]["dingo"]["cpus"] = [1]
                elif fault == "unknown":
                    measured.pop("targets")
                elif fault == "missing":
                    for run in measured["latency_runs"]:
                        run.pop("foreign_cpu_fraction")
                elif fault == "contention":
                    for search in measured["ladders"]:
                        search["steps"][0]["foreign_cpu_fraction"] = 0.30
                elif fault == "host":
                    for run in measured["latency_runs"]:
                        run["host_foreign_cpu_fraction"] = 0.30
                elif fault == "disk":
                    for search in measured["ladders"]:
                        search["steps"][0]["foreign_disk_mb_s"] = None
                else:
                    measured["manifest"]["network"] = "vector-testnet"
                grade = self.assertVerdict(measured, "unproven")
                self.assertEqual(grade["workloads"]["common"]["verdict"], "unproven")

    def test_the_compared_servers_need_the_same_cores_apart_from_the_clients(self):
        measured = report()
        measured["host"] = {"cpus": [3]}
        measured["targets"] = {"marrow": {"cpus": [0]}, "dingo": {"cpus": [1]}}
        self.assertVerdict(measured, "unproven", "same CPU set")
        measured["targets"]["dingo"]["cpus"] = [0]
        measured["host"]["cpus"] = [0, 3]
        self.assertVerdict(measured, "unproven", "load driver shares CPUs")

    def test_cpu_ratio_needs_both_servers(self):
        measured = report()
        for run in measured["latency_runs"]:
            run["cpu_s"] = 0.1 if run["target"] == "marrow" else None
        self.assertIsNone(workload.grade(measured)["workloads"]["common"]["cpu_ratio"])
        for run in measured["latency_runs"]:
            run["cpu_s"] = 0.1 if run["target"] == "marrow" else 0.4
        self.assertEqual(workload.grade(measured)["workloads"]["common"]["cpu_ratio"], 0.25)


def digest(text, **rules):
    return workload.digest(workload.parse(text), rules)


class Answers(unittest.TestCase):
    def test_digests_compare_values_not_spelling(self):
        self.assertEqual(digest(b'{"a":1.0,"b":0.50}'), digest(b'{"b":5e-1,"a":1}'))
        self.assertNotEqual(digest(b'{"a":1}'), digest(b'{"a":"1"}'))
        self.assertNotEqual(digest(b'{"a":1}'), digest(b'{"a":true}'))
        self.assertNotEqual(digest(b"12345678901234567890123"), digest(b"12345678901234567890124"))
        self.assertNotEqual(digest(b"0.1000000000000000000000000000001"), digest(b"0.1"))
        self.assertNotEqual(digest(b"[1,2]"), digest(b"[2,1]"))
        self.assertEqual(digest(b"[1,2]", unordered=[""]), digest(b"[2,1]", unordered=[""]))
        self.assertEqual(digest(b'{"x":[{"c":1,"n":"a"}]}', ignore=["/x/*/c"]),
                         digest(b'{"x":[{"n":"a"}]}'))
        for bad in (b'{"a":1,"a":2}', b'{"a":NaN}'):
            with self.assertRaises(ValueError):
                workload.parse(bad)

    def test_blockfrost_outcomes(self):
        found = {"expect": {"status": 200, "digest": digest(b'{"a":1}')}}
        absent = {"expect": {"status": 404}}
        error = b'{"status_code":404,"error":"Not Found","message":"text"}'
        for entry, status, body, outcome in (
                (found, 200, b'{"a":1}', "ok"),
                (found, 200, b'{"a":2}', "wrong"),
                (found, 200, b"<html>", "wrong"),
                (found, 404, b"404 page not found", "unavailable"),
                (found, 404, error, "status"),
                (found, 500, b"{}", "status"),
                (absent, 404, error, "ok"),
                (absent, 404, b"404 page not found", "wrong"),
                (absent, 200, b"[]", "status")):
            with self.subTest(status=status, body=body):
                self.assertEqual(workload.judge("blockfrost", "x", entry, status, body)[0], outcome)

    def test_ogmios_outcomes(self):
        found = {"expect": {"digest": digest(b"7")}}
        refused = {"expect": {"error_code": 2001}}

        def reply(member, ident="x"):
            return json.dumps({"jsonrpc": "2.0", **member, "id": ident}).encode()

        for entry, status, body, outcome in (
                (found, 200, reply({"result": 7}), "ok"),
                (found, None, reply({"result": 7}), "ok"),
                (found, None, reply({"result": 8}), "wrong"),
                (found, None, reply({"result": 7}, "y"), "protocol"),
                (found, 400, reply({"error": {"code": -32601}}), "unavailable"),
                (found, 400, reply({"error": {"code": 2001}}), "status"),
                (found, 404, b"", "unavailable"),
                (refused, 400, reply({"error": {"code": 2001, "message": "any"}}), "ok"),
                (refused, 400, reply({"error": {"code": 2002}}), "wrong"),
                (refused, 200, reply({"result": 7}), "wrong")):
            with self.subTest(status=status, body=body):
                self.assertEqual(workload.judge("ogmios", "x", entry, status, body)[0], outcome)

    def test_refuses_writes_drafts_and_other_hosts(self):
        base = draft()
        workload.validate(base, frozen=False)
        with self.assertRaisesRegex(workload.Refused, "schema"):
            workload.validate(base, frozen=True)
        for change in (
                {"api": "ogmios", "requests": {"send": {
                    "method": "submitTransaction", "expect": {}}}},
                {"load": {**base["load"], "transport": "websocket"}},
                {"loadd": {}}):
            with self.subTest(change=change), self.assertRaises(workload.Refused):
                workload.validate({**base, **change}, frozen=False)
        for url in ("http://localhost:1", "http://10.0.0.1:1", "https://127.0.0.1:1",
                    "http://127.0.0.1", "http://u@127.0.0.1:1", "http://127.0.0.1:1/a?b"):
            with self.subTest(url=url), self.assertRaises(workload.Refused):
                workload.loopback(url, "--marrow")
        self.assertEqual(workload.loopback("http://127.0.0.1:80/api/v0/", "x"), (80, "/api/v0"))


class Session:
    """A connection that echoes each request and its number; the n-th takes delays[n] s."""

    def __init__(self, delays=(), fail=False):
        self.delays, self.fail, self.count = dict(delays), fail, 0

    def open(self):
        pass

    def exchange(self, request):
        time.sleep(self.delays.get(self.count, 0))
        self.count += 1
        if self.fail:
            raise ConnectionResetError
        return 200, f"{request} {self.count - 1}".encode()

    def close(self):
        pass


def drive(connect, order, rate, timeout=5, workers=1, **options):
    """workload.drive with fake connections, and the answers in the order it checked them."""
    sent = []

    def judge(name, status, body):
        sent.append(body.decode())
        return "ok", "200", None

    wire = {name: name for name in order}
    run = workload.drive(connect, workers, order, wire, rate, timeout, judge, **options)
    return run, sent


def serving(test, server):
    server.daemon_threads = False  # server_close joins them: no thread is left when drive forks
    threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
    test.addCleanup(server.server_close)
    test.addCleanup(server.shutdown)
    return server.server_address[1]


class Scripted(socketserver.StreamRequestHandler):
    """A chunked answer, then one with a length, after which it closes without notice."""

    def handle(self):
        for reply in (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
                      b"3\r\nabc\r\n1\r\nd\r\n0\r\n\r\n",
                      b"HTTP/1.1 404 Not Found\r\nContent-Length: 2\r\n\r\nef"):
            while (line := self.rfile.readline()) != b"\r\n":
                if not line:
                    return
            self.wfile.write(reply)


class Load(unittest.TestCase):
    def test_the_same_order_is_sent_at_the_offered_rate(self):
        order = ["a", "b", "a", "c"] * 5
        started = time.monotonic()
        run, sent = drive(Session, order, 200, warmup=4)
        self.assertGreaterEqual(time.monotonic() - started, (len(order) - 2) / 200)
        # The warm-up went first on the same connection; only the rest is measured.
        self.assertEqual(sent, [f"{name} {n}" for n, name in enumerate(order)][4:])
        self.assertEqual((run["count"], run["outcomes"]), (16, {"ok": 16}))

    def test_a_queued_request_waits_from_its_due_time(self):
        run, _ = drive(lambda: Session({0: 0.2}), ["a"] * 3, 100)
        self.assertGreaterEqual(run["latency_us"][0], 200_000)
        self.assertGreaterEqual(run["latency_us"][1], 150_000)  # due 10 ms after the first

    def test_concurrency_bounds_the_requests_in_flight(self):
        run, _ = drive(lambda: Session({0: 0.05, 1: 0.05}), ["a"] * 8, 1000, workers=4)
        latencies = sorted(run["latency_us"])
        self.assertLess(latencies[3], 90_000)  # four ran at once
        self.assertGreaterEqual(latencies[4], 90_000)  # four waited for a free connection

    def test_overload_and_errors_are_failures(self):
        run, _ = drive(lambda: Session({0: 0.3}), ["a"] * 5, 100, timeout=0.1)
        self.assertEqual(run["outcomes"], {"ok": 1, "unsent": 4})
        self.assertEqual(run["latency_us"][1:], [-1] * 4)
        run, _ = drive(lambda: Session(fail=True), ["a"] * 3, 100)
        self.assertEqual(run["outcomes"], {"error": 3})

    def test_http_reads_chunks_and_reconnects_after_a_silent_close(self):
        port = serving(self, socketserver.ThreadingTCPServer(("127.0.0.1", 0), Scripted))
        session = workload.Http(port, "", 5, True)
        answers = [session.exchange(("GET", "/x", None)) for _ in range(3)]
        session.close()
        self.assertEqual(answers, [(200, b"abcd"), (404, b"ef"), (200, b"abcd")])

    def test_search_brackets_the_sustained_rate(self):
        def server(capacity, ceiling=10_000):
            def step(rate):
                verdict = ("client" if rate > ceiling else
                           "pass" if rate <= capacity else "fail")
                return {"rate": rate, "verdict": verdict, "correct_rps": rate}
            return step

        found = workload.search([50, 100, 200, 400], 1.1, server(137))
        low, high = found["highest_pass"], found["lowest_fail"]
        self.assertTrue(low <= 137 < high and high / low <= 1.1, (low, high))
        self.assertEqual(found["sustained_rps"], low)
        limited = workload.search([50, 100, 200], 1.1, server(1000, ceiling=150))
        self.assertEqual((limited["highest_pass"], limited["lowest_fail"]), (100, None))
        self.assertIsNone(workload.search([200], 1.1, server(137))["highest_pass"])

    def test_cpu_time_needs_the_same_processes(self):
        before = workload.process_times([os.getpid()])
        sum(range(1_000_000))
        self.assertGreaterEqual(
            workload.cpu_seconds(before, workload.process_times([os.getpid()])), 0)
        child = subprocess.Popen([sys.executable, "-c", "pass"])
        child.wait()
        self.assertEqual(workload.process_times([child.pid]), {child.pid: None})
        self.assertIsNone(workload.cpu_seconds({child.pid: (1, 1)}, {child.pid: None}))

    def test_other_work_is_what_the_lab_did_not_use(self):
        start = (100.0, 50.0, 1000.0, 5e6)  # time, server CPUs busy, other host CPU, disk bytes
        stop = (110.0, 61.0, 1000.0 + 0.05 * 10 * os.cpu_count(), 205e6)
        found = workload.foreign_work(start, stop, 10.0, [0, 1])
        self.assertAlmostEqual(found["foreign_cpu_fraction"], 0.05)  # 1 s of 2 CPUs in 10 s
        self.assertAlmostEqual(found["host_foreign_cpu_fraction"], 0.05)  # of all host CPUs
        self.assertAlmostEqual(found["foreign_disk_mb_s"], 20.0)
        # An unreadable counter proves nothing; a rounding below zero is no work.
        found = workload.foreign_work(start, (110.0, 59.0, math.nan, math.nan), 10.0, [0, 1])
        self.assertEqual(found, {"foreign_cpu_fraction": 0.0, "host_foreign_cpu_fraction": None,
                                 "foreign_disk_mb_s": None})

    def test_the_lab_holds_the_driver_and_every_server(self):
        unit = workload.nodes.CGROUPS / "system.slice/lab.service"
        outside = workload.nodes.CGROUPS / "user.slice/user-1000.slice"
        cgroups = {"self": unit / "harness", 1: unit / "marrow", 2: unit / "dingo",
                   3: outside / "user@1000.service/app.slice/run-5.scope"}
        with mock.patch.object(workload.nodes, "cgroup_of", cgroups.__getitem__):
            self.assertEqual(workload.lab_of([1, 2]), unit)
            self.assertIsNone(workload.lab_of([1, 3]))  # its work would count as other work
            cgroups["self"] = outside / "session-2.scope"
            self.assertIsNone(workload.lab_of([1, 2]))


def answer(value, status=200):
    return status, json.dumps(value).encode()


def blockfrost_routes():
    return {
        "/api/v0/blocks/latest": answer({"slot": 1000, "hash": HASH, "height": 7}),
        "/api/v0/epochs/latest/parameters": (200, b'{"min_fee_a":44,"a0":0.30,"epoch":5}'),
        "/api/v0/addresses/addr1": answer({"amount": [{"unit": "lovelace", "quantity": "7"}]}),
        "/api/v0/txs/none": answer(
            {"status_code": 404, "error": "Not Found", "message": "no"}, 404),
    }


def draft():
    limits = {"p95_ms": 5000, "p99_ms": 5000}
    params = {"a0": 0.3, "epoch": 5, "min_fee_a": 44}
    return {
        "schema": workload.DRAFT_SCHEMA, "api": "blockfrost", "point": POINT,
        "requests": {
            "tip": {"path": "/blocks/latest", "expect": {"status": 200}},
            "params": {"path": "/epochs/latest/parameters",
                       "expect": {"status": 200, "value": params}},
            "address": {"path": "/addresses/addr1", "expect": {"status": 200}},
            "missing": {"path": "/txs/none", "expect": {"status": 404}},
        },
        "workloads": {
            "common": {"mix": ["tip", "params", "tip", "missing"], "rate": 200,
                       "duration_s": 0.1, "warmup": 3, "ladder": [200], "limits": limits},
            "large": {"mix": ["address", "params"], "rate": 100, "duration_s": 0.1,
                      "warmup": 0, "limits": limits},
        },
        "load": {"transport": "http", "persistent": True, "concurrency": 1, "timeout_ms": 5000,
                 "rounds": 1, "settle_s": 0, "max_lag_ms": 10_000},
    }


class Blockfrost(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    disable_nagle_algorithm = True

    def do_GET(self):
        self.server.seen.append(self.path)
        route = self.server.routes.get(self.path, (404, b"404 page not found"))
        status, body = route() if callable(route) else route
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


GUID = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


class Ogmios(socketserver.StreamRequestHandler):
    """A WebSocket session that answers each method from the server's table."""
    disable_nagle_algorithm = True

    def handle(self):
        headers = {}
        while (line := self.rfile.readline()) not in (b"\r\n", b""):
            name, _, value = line.partition(b":")
            headers[name.strip().lower()] = value.strip()
        accept = base64.b64encode(hashlib.sha1(headers[b"sec-websocket-key"] + GUID).digest())
        self.wfile.write(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
                         b"Connection: Upgrade\r\nSec-WebSocket-Accept: " + accept + b"\r\n\r\n")
        methods = []
        self.server.sessions.append(methods)
        while len(head := self.rfile.read(2)) == 2 and head[0] & 0x0F == 1:
            length = head[1] & 0x7F
            if length >= 126:
                length = int.from_bytes(self.rfile.read(2 if length == 126 else 8), "big")
            mask = self.rfile.read(4)
            request = json.loads(bytes(
                byte ^ mask[index % 4] for index, byte in enumerate(self.rfile.read(length))))
            methods.append(request["method"])
            reply = json.dumps({"jsonrpc": "2.0", **self.server.answers[request["method"]],
                                "id": request["id"]}).encode()
            size = (bytes([len(reply)]) if len(reply) < 126
                    else b"\x7e" + len(reply).to_bytes(2, "big"))
            self.wfile.write(b"\x81" + size + reply)


class CommandLine(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)

    def blockfrost(self, routes):
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Blockfrost)
        server.routes, server.seen = routes, []
        return server, f"http://127.0.0.1:{serving(self, server)}/api/v0"

    def ogmios(self, answers):
        server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Ogmios)
        server.answers, server.sessions = answers, []
        return server, f"http://127.0.0.1:{serving(self, server)}"

    def freeze(self, value, oracle):
        source, manifest = self.folder / "draft.json", self.folder / "manifest.json"
        source.write_text(json.dumps(value))
        workload.freeze(source, manifest, oracle, "the test server")
        return manifest

    def cli(self, *args):
        return subprocess.run([sys.executable, str(CLI), *map(str, args)], capture_output=True,
                              text=True, timeout=60)

    def run_of(self, manifest, marrow, dingo, *extra):
        path = self.folder / "report.json"
        done = self.cli("run", manifest, path, "--marrow", marrow, "--dingo", dingo, *extra)
        return done, json.loads(path.read_text()) if path.exists() else None

    def test_freeze_and_replay_the_frozen_mix_on_both_servers(self):
        ours, marrow = self.blockfrost(blockfrost_routes())
        routes = blockfrost_routes()
        routes["/api/v0/epochs/latest/parameters"] = (200, b'{"epoch":5,"a0":3e-1,"min_fee_a":44}')
        del routes["/api/v0/addresses/addr1"]
        theirs, dingo = self.blockfrost(routes)
        source, manifest = self.folder / "draft.json", self.folder / "manifest.json"
        source.write_text(json.dumps(draft()))
        freeze = ("freeze", source, manifest, "--oracle", marrow, "--source", "the test server")
        done = self.cli(*freeze)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(self.cli(*freeze).returncode, 2)  # a manifest is never replaced
        ours.seen.clear()

        done, measured = self.run_of(manifest, marrow, dingo, "--marrow-pid", os.getpid(),
                                     "--dingo-pid", os.getpid())
        self.assertEqual(done.returncode, 2, done.stdout + done.stderr)  # one short round
        self.assertEqual(measured["point_mismatches"], [])
        self.assertEqual(list(measured["excluded"]), ["address"])
        self.assertEqual(measured["workloads"]["large"]["replayed"], ["params"])
        self.assertEqual(theirs.seen.count("/api/v0/addresses/addr1"), 2)  # preflight only
        for run in measured["latency_runs"]:
            self.assertEqual(run["outcomes"], {"ok": run["count"]}, run["failures"])
            self.assertIsNotNone(run["cpu_s"])
            self.assertIsNotNone(run["foreign_cpu_fraction"])
        self.assertIn("load driver shares CPUs", done.stdout)
        self.assertTrue(all(step["foreign_cpu_fraction"] is not None
                            for entry in measured["ladders"] for step in entry["steps"]))
        # After the point check and the preflight: warm-up, then measured, in the frozen order.
        paths = {name: "/api/v0" + entry["path"] for name, entry in draft()["requests"].items()}
        mix = draft()["workloads"]["common"]["mix"]
        self.assertEqual(ours.seen[9:32], [paths[mix[n % 4]] for n in range(23)])
        self.assertIn("no ratio for address: dingo unavailable (404)", done.stdout)
        self.assertEqual(self.cli("grade", self.folder / "report.json").returncode, 2)

    def test_a_wrong_marrow_answer_fails(self):
        _, oracle = self.blockfrost(blockfrost_routes())
        manifest = self.freeze(draft(), oracle)
        routes = blockfrost_routes()
        routes["/api/v0/epochs/latest/parameters"] = answer({"min_fee_a": 45, "a0": 0.3,
                                                             "epoch": 5})
        _, marrow = self.blockfrost(routes)
        done, measured = self.run_of(manifest, marrow, oracle, "--probe")
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        self.assertIn("marrow answers params wrongly", done.stdout)
        self.assertEqual(measured["latency_runs"], [])

    def test_each_answer_is_checked_also_after_a_correct_one(self):
        _, oracle = self.blockfrost(blockfrost_routes())
        manifest = self.freeze(draft(), oracle)
        routes = blockfrost_routes()
        right = routes["/api/v0/epochs/latest/parameters"]
        answers = itertools.chain([right] * 2, itertools.cycle([answer({}), right]))
        routes["/api/v0/epochs/latest/parameters"] = lambda: next(answers)  # preflight: right
        _, marrow = self.blockfrost(routes)
        done, measured = self.run_of(manifest, marrow, oracle)
        self.assertEqual(measured["preflight"]["params"]["marrow"]["outcome"], "ok", done.stderr)
        run = next(run for run in measured["latency_runs"] if run["target"] == "marrow")
        self.assertGreater(run["outcomes"]["wrong"], 0)
        self.assertGreater(run["outcomes"]["ok"], 0)
        self.assertEqual(sum(value < 0 for value in run["latency_us"]), run["outcomes"]["wrong"])

    def test_only_other_work_repeats_a_step(self):
        _, marrow = self.blockfrost(blockfrost_routes())
        _, dingo = self.blockfrost(blockfrost_routes())
        manifest = json.loads(self.freeze(draft(), marrow).read_bytes())
        steps = 6  # per server: both latency runs and the one rate of the common ladder
        most = steps * workload.VOID_MOST
        at_limit = {key: limit for key, limit, *_ in LIMITS}
        for tries, void, reason in (
                ([{}], 0, ""),
                ([{"foreign_cpu_fraction": 0.05001}, {}], 1, ""),
                ([{"host_foreign_cpu_fraction": 0.051}, {"foreign_disk_mb_s": 20.1}, {}], 2, ""),
                ([{"foreign_cpu_fraction": 0.5}], most, "up to 50.0% of the server CPUs"),
                ([{"foreign_disk_mb_s": 30}], most, "up to 30.0 MB/s"),
                ([{"host_foreign_cpu_fraction": None}], 0, "of other CPU use on the host"),
                ([{"foreign_disk_mb_s": None, "host_foreign_cpu_fraction": 0.5}], most,
                 "missing measurements of other disk work"),
                ([{"process_lost": True, "foreign_disk_mb_s": 30}], 0, "exited or restarted")):
            with self.subTest(tries=tries):
                real, sent = workload.drive, []

                def drive(*args):
                    run = real(*args)
                    run.update(at_limit)
                    run.update(tries[min(len(sent), len(tries) - 1)])
                    run["latency_us"] = [9_000_000] * run["count"]  # slow is no reason
                    sent.append(run["rate"])
                    return run

                with mock.patch.object(workload, "drive", drive):
                    measured = workload.run_benchmark(
                        manifest, "0" * 64, {"marrow": marrow, "dingo": dingo},
                        {"marrow": [], "dingo": []})
                self.assertEqual((len(sent), len(measured["void"])), (steps + void, void))
                last = at_limit | tries[-1]
                kept = [*measured["latency_runs"],
                        *(step for entry in measured["ladders"] for step in entry["steps"])]
                self.assertEqual([[run[key] for key in at_limit] for run in kept],
                                 [[last[key] for key in at_limit]] * len(kept))
                reasons = str(measured["grade"]["reasons"])
                self.assertEqual(any(text in reasons for text in
                                     ("used up to", "missing measurements", "exited")),
                                 bool(reason))
                self.assertIn(reason, reasons)

    def test_no_load_when_a_server_is_at_another_point(self):
        _, marrow = self.blockfrost(blockfrost_routes())
        manifest = self.freeze(draft(), marrow)
        routes = blockfrost_routes()
        routes["/api/v0/blocks/latest"] = answer({"slot": 999, "hash": HASH, "height": 7})
        _, dingo = self.blockfrost(routes)
        done, measured = self.run_of(manifest, marrow, dingo)
        self.assertEqual(done.returncode, 2, done.stdout + done.stderr)
        self.assertIn("point mismatch (before the load, dingo)", done.stdout)
        self.assertEqual((measured["preflight"], measured["latency_runs"]), ({}, []))

    def test_only_the_private_loopback(self):
        _, marrow = self.blockfrost(blockfrost_routes())
        manifest = self.freeze(draft(), marrow)
        done, measured = self.run_of(manifest, marrow, "http://192.0.2.1:3000/api/v0")
        self.assertEqual((done.returncode, measured), (2, None))
        self.assertIn("refused: --dingo must be http://127.0.0.1:PORT", done.stderr)

    def test_grade_exit_status(self):
        path = self.folder / "report.json"
        for measured, status in ((report(), 0), (report(marrow=1700), 1),
                                 (report(rounds=2), 2)):
            path.write_text(json.dumps(measured))
            done = self.cli("grade", path)
            self.assertEqual(done.returncode, status, done.stdout + done.stderr)

    def test_ogmios_sessions_acquire_the_point(self):
        tip = {"slot": 1000, "id": HASH}
        answers = {
            "queryNetwork/tip": {"result": tip}, "queryLedgerState/tip": {"result": tip},
            "queryNetwork/blockHeight": {"result": 7},
            "acquireLedgerState": {"result": {"acquired": "ledgerState", "point": tip}},
            "queryLedgerState/utxo": {"result": [{"index": 1}, {"index": 2}]},
            "queryLedgerState/constitution": {"result": {"guardrails": None}},
        }
        _, marrow = self.ogmios(answers)
        theirs, dingo = self.ogmios({
            **answers, "queryLedgerState/utxo": {"result": [{"index": 2}, {"index": 1}]},
            "queryLedgerState/constitution": {"error": {"code": -32601, "message": "unknown"}}})
        limits = {"p95_ms": 5000, "p99_ms": 5000}
        value = {
            "schema": workload.DRAFT_SCHEMA, "api": "ogmios", "point": POINT,
            "requests": {
                "tip": {"method": "queryNetwork/tip", "expect": {}},
                "utxo": {"method": "queryLedgerState/utxo", "unordered": [""],
                         "expect": {"value": [{"index": 2}, {"index": 1}]}},
                "constitution": {"method": "queryLedgerState/constitution", "expect": {}},
            },
            "workloads": {
                "common": {"mix": ["tip", "utxo"], "rate": 100, "duration_s": 0.1,
                           "warmup": 2, "ladder": [100], "limits": limits},
                "large": {"mix": ["utxo", "constitution"], "rate": 100, "duration_s": 0.1,
                          "warmup": 0, "limits": limits},
            },
            "load": {"transport": "websocket", "acquire": True, "persistent": True,
                     "concurrency": 2, "timeout_ms": 5000, "rounds": 1, "settle_s": 0,
                     "max_lag_ms": 10_000},
        }
        done, measured = self.run_of(self.freeze(value, marrow), marrow, dingo)
        self.assertEqual(done.returncode, 2, done.stdout + done.stderr)
        self.assertEqual(measured["excluded"],
                         {"constitution": "dingo unavailable (rpc:-32601)"})
        for run in measured["latency_runs"]:
            self.assertEqual(run["outcomes"], {"ok": run["count"]}, run["failures"])
        loaded = [methods for methods in theirs.sessions if "queryLedgerState/utxo" in methods]
        self.assertTrue(loaded)
        self.assertEqual({methods[0] for methods in loaded}, {"acquireLedgerState"})


if __name__ == "__main__":
    unittest.main()
