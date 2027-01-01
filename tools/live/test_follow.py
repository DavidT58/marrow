"""The judge of follow.py on synthetic records, the record files and prepare:
python3 -m pytest tools/live/test_follow.py"""

import contextlib
import hashlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import follow  # noqa: E402

T0 = 1_800_000_000.0
EVERY = 60.0  # seconds between blocks, cycles and slots of one block
EPOCH = 21600.0  # slots: four epochs a day
DAYS = 1.0


def block(height):
    return f"{height:064x}"


def chain_record(node, kind, height, t, run=1, digest=None, old=False):
    record = {"k": kind, "n": node, "t": t, "m": t - T0, "run": run, "b": height,
              "slot": int(height * EVERY), "h": digest or block(height)}
    return record | {"old": True} if old else record


def synthetic(days=1.1):
    """A clean record: both followers on one chain, Marrow 5 ms after the stock node, state
    comparisons each hour, and a planned restart of Marrow."""
    count = int(days * 86400 / EVERY)
    chain = [chain_record(node, "tip", 0, T0) for node in follow.NODES]
    samples, state = [], []
    for height in range(1, count):
        t = T0 + height * EVERY
        chain += [chain_record("stock", "f", height, t),
                  chain_record("marrow", "f", height, t + 0.005)]
        tip = [int(height * EVERY), block(height), height]
        samples.append({"k": "cycle", "t": t + 1, "tips": {"marrow": tip, "stock": tip},
                        "pids": {"marrow": 10, "stock": 11}})
        if height % 60 == 0:  # each hour
            state.append({"k": "state", "t": t + 2, "slot": int((height - 5) * EVERY),
                          "valid": True, "results": {"chain point": "exact", "UTxO": "exact"}})
        if height % 10 == 0:
            for name, pid in (("marrow", 10), ("stock", 11), ("observer", 12)):
                samples.append({"k": "proc", "t": t + 3, "n": name, "pid": pid, "started": T0 - 9,
                                "cpu": height / 10, "rss": 100 << 20, "peak": 200 << 20,
                                "threads": 8, "fds": 20, "db": height << 12})
    events = [{"k": "observer", "event": "start", "t": T0, "run": 1},
              {"k": "up", "n": "marrow", "t": T0, "pid": 10, "started": T0 - 9},
              {"k": "up", "n": "stock", "t": T0, "pid": 11, "started": T0 - 9},
              {"k": "eras", "t": T0, "eras": [[0, 0, int(EPOCH)]]},
              {"k": "down", "n": "marrow", "t": T0 + 40010, "pid": 10, "seen": T0 + 40000},
              {"k": "up", "n": "marrow", "t": T0 + 40020, "pid": 13, "started": T0 + 40015}]
    notes = [{"k": "note", "t": T0 + 39990, "node": "marrow", "text": "planned restart"}]
    mempool = [{"k": "tx", "t": T0 + 100, "n": node, "id": block(1)} for node in follow.NODES]
    config = {"schema": follow.SCHEMA, "network": "vector-mainnet", "mode": "run",
              "release": "10.5.3", "marrow_version": "marrow test"}
    return follow.Record(config, chain=chain, samples=samples, state=state, events=events,
                         notes=notes, mempool=mempool)


def at(record, node, height):
    """The position of the roll forward of `node` to `height` in the chain stream."""
    return next(i for i, r in enumerate(record.streams["chain"])
                if r["k"] == "f" and r["n"] == node and r["b"] == height)


def branch(record, height, depth, seconds):
    """After the block at `height`, Marrow takes a branch of `depth` blocks of its own, stays
    on it for `seconds`, and comes back. Its later blocks wait until then."""
    stream = record.streams["chain"]
    t = stream[at(record, "marrow", height)]["t"]
    low = height - depth + 1
    extra = [chain_record("marrow", "r", low - 1, t + 0.001)]
    extra += [chain_record("marrow", "f", h, t + 0.002, digest=follow.forged(block(h)))
              for h in range(low, height + 1)]
    back = t + 0.002 + seconds
    extra.append(chain_record("marrow", "r", low - 1, back))
    extra += [chain_record("marrow", "f", h, back + 0.001 * (h - low + 1))
              for h in range(low, height + 1)]
    for r in stream:
        if r["n"] == "marrow" and r["k"] == "f" and height < r["b"] and r["t"] < back:
            r["t"] = back + 0.01 + r["b"] * 1e-6
    stream += extra


def judged(record, **limits):
    return follow.judge(record, days=DAYS, epochs=3, limits=limits)


class Verdict(unittest.TestCase):
    def assert_fails(self, record, *expected):
        report = judged(record)
        self.assertEqual(report["verdict"], "fail")
        for text in expected:
            self.assertTrue(any(text in f for f in report["failures"]), report["failures"])
        return report

    def assert_passes(self, record):
        report = judged(record)
        self.assertEqual((report["verdict"], report["failures"]), ("pass", []))
        return report

    def test_a_clean_record_passes_and_is_measured(self):
        report = self.assert_passes(synthetic())
        self.assertEqual(report["delay_ms"]["p50"], 5.0)
        self.assertEqual(report["epochs"]["changes"], 4)
        self.assertEqual([s["planned"] for s in report["stops"]], [True])
        self.assertEqual(report["mempool"]["share_seen_by_both"], 1.0)
        self.assertEqual(report["processes"]["marrow"]["restarts"], 0)
        self.assertEqual(report["blocks"]["only_marrow"]["count"], 0)

    def test_each_fault_turns_the_verdict(self):
        self.assertEqual(set(follow.FAULTS), set(follow.EXPECTED))
        for name, expected in follow.EXPECTED.items():
            with self.subTest(fault=name):
                self.assert_fails(follow.inject(synthetic(), name, days=DAYS), expected)

    def test_a_short_difference_passes_and_is_listed(self):
        record = synthetic()
        branch(record, 500, 1, 20)
        report = self.assert_passes(record)
        self.assertEqual(report["forks"]["differences"]["count"], 1)
        self.assertAlmostEqual(report["forks"]["differences"]["longest_seconds"], 20, delta=0.1)
        self.assertEqual(report["blocks"]["only_marrow"]["count"], 1)

    def test_a_difference_over_the_time_limit_fails(self):
        record = synthetic()
        branch(record, 500, 1, 150)
        report = self.assert_fails(record, "chain difference of 1 blocks for 150 s")
        self.assertEqual(len(report["failures"]), 1)

    def test_a_difference_deeper_than_the_limit_fails(self):
        for depth, verdict in ((5, "pass"), (6, "fail")):
            with self.subTest(depth=depth):
                record = synthetic()
                branch(record, 500, depth, 1)
                report = judged(record)
                self.assertEqual(report["verdict"], verdict, report["failures"])
                self.assertEqual(report["forks"]["rollbacks"]["marrow"]["deepest"], depth)

    def test_a_note_covers_one_stop_of_a_node(self):
        record = synthetic()
        record.streams["events"] += [
            {"k": "down", "n": "marrow", "t": T0 + 40200, "pid": 13, "seen": T0 + 40190},
            {"k": "up", "n": "marrow", "t": T0 + 40210, "pid": 14, "started": T0 + 40205}]
        report = self.assert_fails(record, "unplanned stop of marrow")
        self.assertEqual([s["planned"] for s in report["stops"]], [True, False])

    def test_a_stop_of_the_stock_node_needs_a_note(self):
        record = synthetic()
        record.streams["events"].append(
            {"k": "down", "n": "stock", "t": T0 + 40010, "pid": 11, "seen": T0 + 40000})
        self.assert_fails(record, "unplanned stop of stock")

    def test_a_note_for_one_node_does_not_cover_the_other(self):
        record = synthetic()
        record.streams["notes"][0]["node"] = "stock"
        self.assert_fails(record, "unplanned stop of marrow")

    def test_only_a_gap_over_the_limit_fails(self):
        for seconds, verdict in ((540, "pass"), (660, "fail")):
            with self.subTest(seconds=seconds):
                record = synthetic()
                record.streams["samples"] = [
                    r for r in record.streams["samples"]
                    if not (r["k"] == "cycle" and 30000 < r["t"] - T0 <= 30000 + seconds)]
                report = judged(record)
                self.assertEqual(report["verdict"], verdict, report["failures"])

    def test_a_node_that_stays_behind_over_the_limit_fails(self):
        for seconds, verdict in ((240, "pass"), (360, "fail")):
            with self.subTest(seconds=seconds):
                record = synthetic()
                for r in record.streams["chain"]:
                    if r["n"] == "marrow" and r["k"] == "f" and r["b"] >= 900:
                        r["t"] += seconds
                report = judged(record)
                self.assertEqual(report["verdict"], verdict, report["failures"])

    def test_a_switch_to_another_branch_is_no_lag(self):
        """Both nodes give up a block 30 s after they got it, Marrow 3 ms before the stock
        node."""
        record = synthetic()
        stream = record.streams["chain"]
        t = stream[at(record, "marrow", 500)]["t"] + 30
        other = follow.forged(block(500))
        stream += [chain_record("marrow", "r", 499, t),
                   chain_record("marrow", "f", 500, t + 0.001, digest=other),
                   chain_record("stock", "r", 499, t + 0.003),
                   chain_record("stock", "f", 500, t + 0.004, digest=other)]
        report = judged(record, lag=20)
        self.assertEqual(report["verdict"], "pass", report["failures"])
        self.assertLess(report["behind_seconds_max"]["marrow"], 1)

    def test_an_observer_restart_spans_no_lag_and_no_difference(self):
        """The observer stops while Marrow holds another block at the tip and the next block of
        the stock node is the last record; the next run reads both backlogs, the stock one
        first."""
        record = synthetic()
        stream = record.streams["chain"]
        stop = T0 + 501 * EVERY
        back = stop + 450
        stream[at(record, "marrow", 500)]["h"] = follow.forged(block(500))
        kept = [r for r in stream if r["t"] <= stop]
        missed = [chain_record("stock", "f", h, back + h * 1e-6, run=2, old=True)
                  for h in range(502, 509)]
        missed.append(chain_record("marrow", "r", 499, back + 1, run=2, old=True))
        missed += [chain_record("marrow", "f", h, back + 1 + h * 1e-6, run=2, old=True)
                   for h in range(500, 509)]
        stream[:] = kept + missed + [r | {"run": 2} for r in stream if r["t"] > back]
        record.streams["samples"] = [r for r in record.streams["samples"]
                                     if not stop < r["t"] < back]
        record.streams["events"].append(
            {"k": "observer", "event": "start", "t": back, "run": 2})
        self.assert_passes(record)

    def test_an_answer_of_another_encoding_counts_but_does_not_fail(self):
        record = synthetic()
        record.streams["state"][3]["results"]["chain point"] = "equivalent"
        report = self.assert_passes(record)
        self.assertEqual(report["state"]["equivalent"], {"chain point": 1})

    def test_a_query_that_only_the_stock_node_answers_fails(self):
        record = synthetic()
        record.streams["state"][3]["results"]["GetGovState"] = "unavailable: closed"
        self.assert_fails(record, "differing state answer at slot")

    def test_a_record_that_ends_just_after_a_boundary_needs_no_comparison_there(self):
        record = synthetic(days=1.002)  # ends 60 s after the fourth epoch change
        report = self.assert_passes(record)
        self.assertEqual(report["epochs"]["changes"], 4)

    def test_eras_without_slots_take_no_epoch(self):
        eras = follow.era_table([[[0, 0, 0], [0, 0, 0], [21600, 1000]],
                                 [[0, 0, 0], None, [432000, 1000]]])
        self.assertEqual(follow.epoch_of(431999, eras), 0)
        self.assertEqual(follow.epoch_of(864000, eras), 2)


class Files(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="follow-test.")
        self.addCleanup(temporary.cleanup)
        self.out = Path(temporary.name)

    def test_a_line_that_was_half_written_is_skipped_and_ended(self):
        (self.out / "chain.jsonl").write_bytes(b'{"k":"f","t":1}\n{"k":"f","t":2')
        follow.Writer(self.out)("chain", {"k": "f", "t": 3})
        self.assertEqual([r["t"] for r in follow.records(self.out, "chain")], [1, 3])

    def write(self, record):
        (self.out / "follow.json").write_text(json.dumps(record.config))
        writer = follow.Writer(self.out)
        for name, stream in record.streams.items():
            for r in stream:
                writer(name, r)

    def report(self, *argv):
        with contextlib.redirect_stdout(io.StringIO()) as out, \
                contextlib.redirect_stderr(io.StringIO()):
            status = follow.main(["report", "--out", str(self.out), "--days", "1", *argv])
        return status, out.getvalue()

    def test_report_exits_by_its_verdict(self):
        self.write(synthetic())
        status, printed = self.report()
        self.assertEqual((status, json.loads(printed)["verdict"]), (0, "pass"))
        status, printed = self.report("--fault", "stop")
        self.assertEqual((status, json.loads(printed)["fault"]), (1, "stop"))

    def test_report_of_a_folder_without_a_record_is_a_harness_error(self):
        self.assertEqual(self.report()[0], 125)


class Prepare(unittest.TestCase):
    CONFIG = ("Protocol: Cardano\n"
              "hasPrometheus:\n  - \"0.0.0.0\"\n  - 14789\n"
              "UseTraceDispatcher: True\n"
              "TraceOptions:\n  '':\n    backends:\n      - 'PrometheusSimple 0.0.0.0 14789'\n"
              "    severity: Debug\n"
              "# a comment\n"
              "EnableP2P: False\n"
              "TargetNumberOfActivePeers: 10\n")

    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="follow-test.")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        genesis = b'{"networkMagic": 42}'
        profile = self.root / "release/share/marrow/profiles/lab"
        (profile / "genesis").mkdir(parents=True)
        (profile / "configuration.yaml").write_text(self.CONFIG)
        (profile / "genesis/shelley.json").write_bytes(genesis)
        (self.root / "release/share/marrow/manifest.json").write_text(json.dumps({"profiles": [{
            "name": "lab", "network_magic": 42, "reference": {"node": "10.5.3"},
            "config": {"path": "configuration.yaml",
                       "sha256": hashlib.sha256(self.CONFIG.encode()).hexdigest()},
            "genesis": {"shelley": {"path": "genesis/shelley.json",
                                    "sha256": hashlib.sha256(genesis).hexdigest()}}}]}))
        for path, text in ((self.root / "release/bin/marrow", "marrow test"),
                           (self.root / "stock/cardano-node", "cardano-node 10.5.3 - linux")):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(f"#!/bin/sh\necho '{text}'\n")
            path.chmod(0o755)

    def prepare(self, topology, *argv, out="out"):
        (self.root / "topology.json").write_text(json.dumps(topology))
        command = ["prepare", "--network", "lab", "--topology", str(self.root / "topology.json"),
                   "--marrow", str(self.root / "release"), "--stock", str(self.root / "stock"),
                   "--marrow-db", str(self.root / "marrow-db"), "--stock-db",
                   str(self.root / "stock-db"), "--out", str(self.root / out), *argv]
        with contextlib.redirect_stdout(io.StringIO()) as printed, \
                contextlib.redirect_stderr(io.StringIO()):
            status = follow.main(command)
        return status, (json.loads(printed.getvalue()) if status == 0 else None)

    def test_the_followers_dial_the_same_peers_and_serve_nothing(self):
        status, plan = self.prepare(
            {"Producers": [{"addr": "127.0.0.1", "port": 5521, "valency": 1}]})
        self.assertEqual(status, 0)
        out = self.root / "out"
        topologies = [json.loads((out / f"{node}-topology.json").read_bytes())
                      for node in follow.NODES]
        self.assertEqual(topologies[0], topologies[1])
        for node in follow.NODES:
            config = (out / f"config/{node}-configuration.yaml").read_text()
            for setting in ('DiffusionMode: "InitiatorOnly"', "PeerSharing: false",
                            "EnableP2P: false", "TargetNumberOfActivePeers: 10"):
                self.assertIn(setting, config.splitlines())
            self.assertNotIn("0.0.0.0", config)
            self.assertNotIn("Debug", config)
            argv = plan[node]["argv"]
            self.assertEqual(argv[argv.index("--host-addr") + 1], "127.0.0.1")
        self.assertTrue((out / "config/genesis/shelley.json").is_file())
        self.assertIn("--out", plan["observer"]["systemd_run"])

    def test_serve_mode_listens_on_loopback_only(self):
        status, plan = self.prepare(
            {"Producers": [{"addr": "127.0.0.1", "port": 5521, "valency": 1}]},
            "--mode", "serve", "--apis")
        self.assertEqual(status, 0)
        argv = plan["marrow"]["argv"]
        self.assertEqual(argv[argv.index("--bind-addr") + 1], "127.0.0.1")
        dingo = (self.root / "out/config/dingo.yaml").read_text()
        self.assertIn('metricsBindAddr: "127.0.0.1"', dingo)
        self.assertIn('storageMode: "api"', dingo)

    def test_the_other_peers_of_root_groups_become_local_roots_that_are_only_dialed(self):
        status, _ = self.prepare({
            "localRoots": [{"accessPoints": [{"address": "127.0.0.1", "port": 1}],
                            "advertise": True, "hotValency": 1}],
            "publicRoots": [{"accessPoints": [{"address": "::1", "port": 2}]}],
            "bootstrapPeers": [{"address": "localhost", "port": 3}], "useLedgerAfterSlot": 5})
        self.assertEqual(status, 0)
        topology = json.loads((self.root / "out/marrow-topology.json").read_bytes())
        self.assertEqual((topology["publicRoots"], topology["bootstrapPeers"],
                          topology["useLedgerAfterSlot"]), ([], None, -1))
        points = [(p["port"], g["advertise"], g["diffusionMode"])
                  for g in topology["localRoots"] for p in g["accessPoints"]]
        self.assertEqual(points, [(1, False, "InitiatorOnly"), (2, False, "InitiatorOnly"),
                                  (3, False, "InitiatorOnly")])

    def test_serve_mode_takes_no_p2p_file_with_a_public_peer(self):
        """Serve mode dials such peers duplex, so they could read from Marrow."""
        public = {"publicRoots": [{"accessPoints": [{"address": "192.0.2.1", "port": 3001}]}]}
        self.assertEqual(self.prepare(public, "--mode", "serve", "--live")[0], 125)
        self.assertEqual(self.prepare(public, "--live")[0], 0)

    def test_a_public_address_needs_live(self):
        topology = {"Producers": [{"addr": "relay-0.vector.mainnet.apexfusion.org",
                                   "port": 5521, "valency": 1}]}
        self.assertEqual(self.prepare(topology)[0], 125)
        self.assertFalse((self.root / "out/follow.json").exists())
        self.assertEqual(self.prepare(topology, "--live")[0], 0)

    def test_the_followers_are_never_peers_of_each_other(self):
        for address in ("127.0.0.1", "localhost", "0.0.0.0"):
            with self.subTest(address=address):
                topology = {"Producers": [{"addr": address, "port": follow.PORT_BASE + 1,
                                           "valency": 1}]}
                self.assertEqual(self.prepare(topology, "--live")[0], 125)

    def test_a_file_that_is_not_the_pinned_one_is_refused(self):
        (self.root / "release/share/marrow/profiles/lab/genesis/shelley.json").write_text("{}")
        topology = {"Producers": [{"addr": "127.0.0.1", "port": 5521, "valency": 1}]}
        self.assertEqual(self.prepare(topology)[0], 125)


if __name__ == "__main__":
    unittest.main()
