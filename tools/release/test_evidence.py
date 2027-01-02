"""Eligibility must not pass on wrong or missing evidence:
python3 -m unittest discover -s tools/release

bundle.py and image.py write the build outputs; only the Ubuntu base layer and the network files
of the image are stand-ins. The qualification records are those of the fixtures of
tools/qualification/test_qualify.py; the migration reports have the fields of rehearse.py."""
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest import mock

import evidence
from evidence import image, nodes, probe, qualify, reference, report
import test_qualify  # evidence puts tools/qualification on the import path

MANIFEST = json.loads(reference.MANIFEST.read_bytes())
POINTS = evidence.release_points()
MARROW, LIBRARY = b"marrow", b"plutus"
SOURCE = {"commit": "1" * 40, "tree": "clean"}
SECONDS = {"cardano-node": 900.0, "dingo": 600.0, "marrow": 300.0}
BUNDLE_LAYER = image.bundle_layer


def sha256(data):
    return hashlib.sha256(data).hexdigest()


# What rehearse.py --dingo-single-peer appends to the Dingo settings.
ONE_PEER = (b"\nvalidateHistorical: true\nstrictUtxoValidation: true\nintersectTip: false\n"
            b"mithril:\n  enabled: false\ngenesisBootstrap:\n  enabled: false\n")

HOSTS = {name: {"id": sha256(f"machine of {name}".encode()), "boot_id": sha256(f"boot of {name}".encode())}
         for name in ("build-0", "build-1", "bench", "source")}


def write(path, data, mode=0o644):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    path.chmod(mode)


def build(folder, host, marrow=MARROW, layer=BUNDLE_LAYER, source=SOURCE):
    """The outputs of one `make image` and its record, in folder/outputs."""
    stage = folder / f"marrow-0.1.0-dev-{image.bundle.PLATFORM}"
    write(stage / "bin/marrow", marrow, 0o755)
    write(stage / "lib/libmarrow_plutus.so", LIBRARY)
    write(stage / "share/marrow/manifest.json", reference.MANIFEST.read_bytes())
    write(stage / "share/marrow/bundle.json", json.dumps(
        {"name": "marrow", "version": "0.1.0-dev", "platform": image.bundle.PLATFORM, "source": source,
         "requires": {}, "profiles": [entry["name"] for entry in MANIFEST["profiles"]]}).encode())
    write(stage / "SHA256SUMS", "".join(
        f"{image.bundle.digest(path)}  {path.relative_to(stage).as_posix()}\n"
        for path in sorted(stage.rglob("*")) if path.is_file()).encode())
    archive = image.bundle.archive(stage)

    def stand_in(*_):
        tree = image.Layer()
        tree.file("etc/os-release", b"test\n")
        return tree

    with mock.patch.multiple(image, ROOT=folder, unpacked=lambda: folder, check_runtime=lambda *_: None,
                             base_layer=stand_in, reference_layer=stand_in, bundle_layer=layer), \
            contextlib.redirect_stdout(io.StringIO()):
        image.build(archive)
    outputs = folder / "outputs"
    outputs.mkdir()
    for path in [archive, *(folder / ".build/image").glob("*")]:
        if path.is_file():
            shutil.copy(path, outputs)
    evidence.write_record(outputs, host)
    return outputs


def without_libraries(files):
    return BUNDLE_LAYER({path: entry for path, entry in files.items() if not path.startswith("lib/")})


def pinned(name, digest, binary):
    """A control binary where reference.py unpacks its pinned archive."""
    return f"/lab/reference/{name}-{digest[:8]}/{binary}"


def sync_report(network):
    """A bench.py report that meets each requirement for the build above."""
    point = POINTS[network]
    release = next(entry for entry in MANIFEST["profiles"] if entry["name"] == network)["reference"]["node"]
    specs = {"cardano-node": {"binary": pinned(f"cardano-node-{release}",
                                               reference.release(MANIFEST, release)["sha256"], "cardano-node")},
             "dingo": {"binary": pinned("dingo-0.103.3", reference.DINGO_SHA256, "dingo")},
             "marrow": {"binary": "/lab/marrow/bin/marrow", "sha256": sha256(MARROW),
                        "version": f"marrow 0.1.0-dev\ngit rev {SOURCE['commit']}, tree clean",
                        "libraries": {"libmarrow_plutus.so": sha256(LIBRARY)}}}
    commit = next(entry["commit"] for entry in MANIFEST["releases"] if entry["node"] == release)
    specs["cardano-node"]["version"] = f"cardano-node {release} - linux-x86_64\ngit rev {commit}"
    specs["dingo"]["version"] = "v0.103.3 (commit 1e97487)"
    for kind, spec in specs.items():
        spec["env"] = {"MARROW_CACHE": "/lab/cache"} if kind == "marrow" else {}
    utxo = {"outputs": point["outputs"], "rows_blake2b256": point["utxo_blake2b256"]}
    order = report.orders(list(specs), 3)
    runs = []
    for turn, row in enumerate(order):
        for position, kind in enumerate(row):
            runs.append({
                "sequence": len(runs), "round": turn, "position": position, "node": kind, "ok": True,
                "argv": [specs[kind]["binary"], "run"],
                "times": {"n2c_s": 0.1, "tip_s": SECONDS[kind] - 1.0, "fetch_s": SECONDS[kind],
                          "query_s": SECONDS[kind], "ready_s": SECONDS[kind], "recovered_s": 1.0},
                "stop": {"status": 0},
                "resources": {"cpu_s": 1.0, "rss_peak_bytes": 1, "written_bytes": 1, "data_bytes": 1,
                              "memory_limit": True, "oom_kills": 0, "remote_sessions": 1,
                              "memory_max_bytes": 16 << 30, "swap_max_bytes": 0,
                              "cpus_allowed": "0", "source_busy_fraction": 0.1,
                              "source_cpu_fraction": 0.1, **dict.fromkeys(report.QUIET, 0.0)},
                "checks": {"state": dict.fromkeys(probe.STRICT, "exact"),
                           "ready_state": dict.fromkeys(probe.READY, "exact"), "utxo": dict(utxo),
                           "serving": {"chainsync_headers": point["height"], "blockfetch_blocks": 1}},
                **({"dingo_yaml": reference.DINGO_CONFIG + nodes.DINGO_STRICT} if kind == "dingo" else {})})
    return {"schema": report.SCHEMA, "network": network, "chunks": point["chunks"], "void": [], "notes": [],
            "harness": evidence.labfiles.hashes(evidence.labfiles.SYNC),
            "source": {"node": f"cardano-node {release}", "tip": {**point["tip"], "era": point["era"]},
                       "utxo": utxo, "sample_blocks": 1,
                       "host": dict(HOSTS["source"])},
            "work": {point["era"]: {"blocks": point["height"], "transactions": point["transactions"],
                                    "redeemers": point["script_runs"], "repeated_redeemers": 0,
                                    "collateral_transactions": point["collateral_transactions"]}},
            "host": dict(HOSTS["bench"]),
            "limits": {"candidate_cpus": [0], "source_cpus": [1], "harness_cpus": [1], "link": "wireguard",
                       "memory_bytes": 16 << 30, "filesystem": "ext4"},
            "tracing": "quiet", "state_check": "full", "nodes": specs, "order": order, "runs": runs}


def migration_report(network, mode, sums):
    """The report of a passed rehearsal of the build above, whose SHA256SUMS has digest `sums`."""
    node = next(entry for entry in MANIFEST["profiles"] if entry["name"] == network)["reference"]["node"]
    clients = {"versions": [16], "tip read by": [f"cardano-cli of cardano-node {node}"]}
    old = f"cardano-node {node} - linux-x86_64 - ghc-9.6" if mode == "run" else "v0.103.3 (commit 1e97487)"
    launch = "cardano-node run --config" if mode == "run" else "dingo serve --config"
    document = {
        "profile": network, "mode": mode, "upstream": f"cardano-node {node}", "stock": old,
        "harness": evidence.labfiles.hashes(evidence.labfiles.MIGRATION),
        "marrow": "marrow 0.1.0-dev", "launch": f"{launch} $LAB/config",
        "bundle": {"path": "/lab/marrow", "listed": True, "marrow_sha256": sha256(MARROW),
                   "sha256sums_sha256": sums},
        "old_volume": {"entries": 9, "bytes": 4300, "sha256": sha256(b"old volume")},
        "refusals": [{"case": case, "exit": code, "message": "refused"}
                     for case, code in (("old volume", 1), ("changed genesis", 2))],
        "blocks": {"upstream": 30, "old": 20, "replayed": 10, "fetched by Marrow": 20,
                   "fetched by the old program on rollback": 10},
        "served_blocks": {"marrow": 30, "rollback": 30},
        "clients": {side: dict(clients) for side in ("old", "marrow", "rollback")},
        "result": "passed"}
    if mode == "serve":
        if node != reference.CLI_RELEASE:
            document["clients"]["marrow"]["tip read by"] = [
                *clients["tip read by"], f"cardano-cli of cardano-node {reference.CLI_RELEASE}"]
        single = not network.startswith("vector-")
        settings = (evidence.ROOT / f"fixtures/operator/relay-{network}.yaml").read_bytes()
        document |= {"dingo_single_peer": single,
                     "dingo_yaml_sha256": sha256(settings + ONE_PEER if single else settings)}
    return document


class Eligibility(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temporary = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temporary.cleanup)
        root = Path(temporary.name)
        cls.builds = {"first": build(root / "first", HOSTS["build-0"]),
                      "second": build(root / "second", HOSTS["build-1"]),
                      "other": build(root / "other", HOSTS["build-1"], b"another marrow"),
                      "thin": build(root / "thin", HOSTS["build-1"], layer=without_libraries)}
        bundle = f"marrow-0.1.0-dev-{image.bundle.PLATFORM}"  # the directory that build() packed
        cls.candidate = qualify.candidate(root / "first" / bundle)
        cls.other_candidate = qualify.candidate(root / "other" / bundle)
        cls.sums = image.bundle.digest(root / "first" / bundle / "SHA256SUMS")
        cls.records = root / "qualification"
        for entry in MANIFEST["profiles"]:
            for mode in qualify.MODES:
                test_qualify.case(cls.records, (entry["name"], mode), cls.candidate)

    def setUp(self):
        self.fresh()

    def fresh(self):
        """A private copy of the build folders and qualification records, and new reports."""
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.work = Path(temporary.name)
        for name, outputs in self.builds.items():
            shutil.copytree(outputs, self.work / name)
        shutil.copytree(self.records, self.work / "qualification")
        self.reports = {network: sync_report(network) for network in POINTS}
        self.migrations = {(network, mode): migration_report(network, mode, self.sums)
                           for network in POINTS for mode in qualify.MODES}
        self.qualifications = [self.work / "qualification"]

    def report_files(self):
        paths = []
        for name, document in self.reports.items():
            paths.append(self.work / f"{name}.json")
            paths[-1].write_text(json.dumps(document))
        return paths

    def migration_files(self):
        paths = []
        for name, document in self.migrations.items():
            paths.append(self.work / f"migration {' '.join(name)}.json")
            paths[-1].write_text(json.dumps(document))
        return paths

    def judge(self, builds=("first", "second")):
        return evidence.check([self.work / name for name in builds], self.report_files(),
                              self.qualifications, self.migration_files())

    def assert_verdict(self, result, check, verdict, reason):
        entry = result["checks"][check]
        self.assertEqual((result["verdict"], entry["verdict"]), (verdict, verdict), entry)
        self.assertIn(reason, " / ".join(entry["failures"] + entry["missing"]))

    def test_complete_evidence_is_eligible_and_awards_no_release(self):
        result = self.judge()
        self.assertEqual(result["verdict"], "pass", json.dumps(result["checks"], indent=1))
        self.assertTrue(result["release"].startswith("not awarded"))
        self.assertEqual(result["artifact"]["marrow_sha256"], sha256(MARROW))
        self.assertEqual((result["artifact"]["candidate_digest"], result["artifact"]["sha256sums_sha256"]),
                         (self.candidate["digest"], self.sums))
        relay = [name for name in result["checks"] if name.startswith(("qualification ", "migration "))]
        self.assertEqual(len(relay), 24)
        [single] = [limit for limit in result["limits"] if "--dingo-single-peer" in limit]
        for network in POINTS:
            self.assertEqual(f"migration {network} serve" in single, not network.startswith("vector-"))
        self.assertEqual(self.judge(), result)

    def test_the_qualification_is_of_the_packaged_bytes(self):
        key = ("vector-mainnet", "serve")

        def folder():
            return self.work / "qualification" / "/".join(key)

        def record(candidate=None, change=None):
            shutil.rmtree(folder())
            test_qualify.case(self.work / "qualification", key, candidate or self.candidate, change=change)

        def lab_build():
            files = dict(self.candidate["files"])
            del files["share/marrow/bundle.json"]  # the same programs, not the packaged files
            record({"digest": qualify.digest(files), "files": files})

        def no_reference(files, entry):
            entry["reference_status"] = 125
            files["reference.log"] = "reference: failed: the port is busy\n"

        def old_harness(files, entry):
            entry["harness"] = {"digest": "0" * 64, "files": {}}

        def edited_log():
            with (folder() / "raw.log").open("a") as stream:
                stream.write("\n")

        cases = [
            (lambda: shutil.rmtree(folder()), "unproven", "no qualification record"),
            (lambda: record(self.other_candidate), "fail", "made with another build"),
            (lab_build, "fail", "made with another build"),
            (lambda: record(change=test_qualify.differ), "fail", "raw: 1 differ"),
            (lambda: record(change=no_reference), "unproven", "the port is busy"),
            (lambda: record(change=old_harness), "fail", "stale: made with another harness"),
            (edited_log, "fail", "stale raw.log"),
        ]
        for change, verdict, reason in cases:
            with self.subTest(reason=reason):
                self.fresh()
                change()
                self.assert_verdict(self.judge(), f"qualification {' '.join(key)}", verdict, reason)
        self.fresh()
        (self.work / "empty").mkdir()
        self.qualifications.append(self.work / "empty")
        self.assert_verdict(self.judge(), f"qualification {self.work / 'empty'}", "unproven", "no case record")

    def test_the_migration_ran_the_packaged_bytes_and_passed(self):
        def bundle(**values):
            return lambda d: d["bundle"].update(values)

        run, serve = ("vector-mainnet", "run"), ("vector-mainnet", "serve")
        prime = ("prime-mainnet", "serve")
        yaml = (evidence.ROOT / "fixtures/operator/relay-vector-mainnet.yaml").read_bytes()
        cases = [
            (run, bundle(marrow_sha256=sha256(b"x")), "fail", "another bin/marrow"),
            (run, lambda d: d.pop("harness"), "unproven", "no hashes of the lab files"),
            (serve, lambda d: d["harness"].pop("tests/relay.py"), "fail", "different lab revision"),
            (run, bundle(sha256sums_sha256=sha256(b"other lib/")), "fail", "not that of the build"),
            (run, lambda d: d["bundle"].pop("sha256sums_sha256"), "unproven", "does not bind"),
            (run, bundle(listed=False), "unproven", "does not bind"),
            (run, lambda d: d.update(marrow="marrow 0.2.0"), "fail", "marrow 0.2.0"),
            (run, lambda d: d.update(result="failed"), "fail", "result is 'failed'"),
            (run, lambda d: d.update(upstream="cardano-node 10.1.4"), "fail", "upstream is not"),
            (run, lambda d: d.update(stock="cardano-node 10.1.4 - linux"), "fail", "old service"),
            (run, lambda d: d.update(launch="dingo serve"), "fail", "not a run launch"),
            (serve, lambda d: d.update(stock="v0.103.2 (commit x)"), "fail", "old service"),
            (run, lambda d: d["refusals"].pop(), "fail", "did not refuse"),
            (run, lambda d: d["refusals"][0].update(exit=0), "fail", "did not refuse"),
            (run, lambda d: d["refusals"][0].update(exit=-9), "fail", "did not refuse"),
            (run, lambda d: d["old_volume"].update(bytes=0), "fail", "digest of the stopped volume"),
            (serve, lambda d: d["blocks"].update({"fetched by Marrow": 0}), "fail", "every upstream block"),
            (prime, lambda d: d["clients"]["marrow"]["tip read by"].pop(), "fail", "did not return"),
            (run, lambda d: d["served_blocks"].update(rollback=29), "fail", "every upstream block"),
            (serve, lambda d: d["clients"]["rollback"].update(versions=[]), "fail", "did not return"),
            (run, lambda d: d["clients"]["marrow"].update(versions=[]), "fail", "did not return"),
            (run, lambda d: d.update(dingo_single_peer=False), "fail", "run mode report"),
            (serve, lambda d: d.pop("dingo_single_peer"), "unproven", "Dingo settings"),
            (serve, lambda d: d.update(dingo_single_peer=True, dingo_yaml_sha256=sha256(yaml + ONE_PEER)),
             "fail", "does not count for vector-mainnet"),
            (prime, lambda d: d.update(dingo_yaml_sha256=sha256(yaml)), "fail", "not those of this checkout"),
            (run, lambda d: d.pop("blocks"), "fail", "unreadable"),
        ]
        for key, change, verdict, reason in cases:
            with self.subTest(key=key, reason=reason):
                self.fresh()
                change(self.migrations[key])
                self.assert_verdict(self.judge(), f"migration {' '.join(key)}", verdict, reason)

    def test_each_rehearsal_needs_one_report(self):
        del self.migrations["cardano-preprod", "run"]
        self.assert_verdict(self.judge(), "migration cardano-preprod run", "unproven", "no migration report")
        self.fresh()
        self.migrations["another", "attempt"] = migration_report("vector-mainnet", "run", self.sums)
        self.assert_verdict(self.judge(), "migration vector-mainnet run", "fail", "only the release report")
        self.fresh()
        self.migrations["vector-mainnet", "run"]["profile"] = "vector-mainet"
        self.assert_verdict(self.judge(), "migration vector-mainet run", "fail", "without a rehearsal")

    def test_the_two_builds(self):
        def record_as(host):
            return lambda: evidence.write_record(self.work / "second", host)

        def newer_bundle():
            shutil.copy(next((self.work / "other").glob("*.tar.gz")), self.work / "second")

        def damaged_image():
            with next((self.work / "second").glob("*-oci.tar")).open("ab") as stream:
                stream.write(bytes(512))

        def other_toolchain():
            path = self.work / "second/build.json"
            document = json.loads(path.read_bytes())
            document["inputs"]["tools/linux-amd64.sha256"] = "0" * 64
            path.write_text(json.dumps(document))

        def other_source():
            path = self.work / "second/build.json"
            document = json.loads(path.read_bytes())
            document["source"]["commit"] = "2" * 40
            path.write_text(json.dumps(document))

        pair = ("first", "second")
        cases = [
            (record_as(HOSTS["build-0"]), pair, "reproducibility", "fail", "one machine"),
            (record_as(HOSTS["build-0"] | {"boot_id": sha256(b"after a reboot")}), pair, "reproducibility",
             "fail", "one machine"),
            (other_toolchain, pair, "build 2", "fail", "pinned inputs"),
            (other_source, pair, "build 2", "fail", "another source"),
            ((lambda: (self.work / "second/build.json").unlink()), pair, "build 2", "unproven", "build.json"),
            ((lambda: None), ("first",), "reproducibility", "unproven", "two readable builds"),
            ((lambda: None), ("first", "missing"), "build 2", "unproven", "0 bundle archives"),
            ((lambda: None), ("first", "other"), "reproducibility", "fail", "bin/marrow"),
            ((lambda: None), ("first", "thin"), "build 2", "fail", "does not hold the bundle's files"),
            (newer_bundle, pair, "build 2", "fail", "images are of another bundle"),
            (damaged_image, pair, "build 2", "fail", "SHA256SUMS does not describe"),
        ]
        for change, builds, check, verdict, reason in cases:
            with self.subTest(reason=reason, builds=builds):
                self.fresh()
                change()
                self.assert_verdict(self.judge(builds), check, verdict, reason)

    def test_a_build_of_a_modified_tree_is_not_eligible(self):
        outputs = build(self.work / "modified", HOSTS["build-0"], source=SOURCE | {"tree": "modified"})
        result = evidence.read_build(outputs, MANIFEST)[0].result()
        self.assertEqual(result["verdict"], "unproven", result)
        self.assertIn("clean commit", " ".join(result["missing"]))

    def test_eligible_dingo_timing_does_not_hide_different_or_unavailable_answers(self):
        run = next(r for r in self.reports["prime-mainnet"]["runs"] if r["node"] == "dingo")
        state = run["checks"]["state"]
        state["UTxO"] = "equivalent"
        state["chain dep state"] = "different"
        state["era history"] = "unavailable: no response"
        del state["genesis config"]
        result = self.judge()["checks"]["sync prime-mainnet"]
        self.assertEqual(result["verdict"], "pass")
        row = next(r for r in result["post_restart"] if r["sequence"] == run["sequence"])
        self.assertEqual((row["node"], row["exact"], row["equivalent"]), ("dingo", len(probe.STRICT) - 4, 1))
        self.assertEqual(row["different"], ["chain dep state"])
        self.assertCountEqual(row["unavailable"], ["era history", "genesis config"])

    def bound(self, run, cutoff=450):
        run.update(ok=False, ready_lower_bound_s=cutoff, times={"n2c_s": 1}, checks={},
                   progress=[[cutoff - 1, 320, 50], [cutoff + 0.1, 330, 51]], longest_stall_s=3,
                   stop={"status": -9})
        run["resources"].update(window_s=cutoff + 0.2)

    def test_control_bounds_do_not_claim_a_restart_or_an_exact_ratio(self):
        doc = self.reports["vector-mainnet"]
        doc["limits"].update(stop_slower=True, timeout_s=900, stall_s=30)
        for run in doc["runs"]:
            if run["round"] and run["node"] != "marrow":
                self.bound(run)
        result = self.judge()["checks"]["sync vector-mainnet"]
        self.assertEqual(result["verdict"], "pass", result)
        self.assertEqual(len(result["stopped_controls"]), 4)
        self.assertEqual([r["sequence"] for r in result["post_restart"]], [0, 1, 2, 4, 6])
        gate = result["lab_gate"]
        self.assertIsNone(gate["control"])
        self.assertIsNone(gate["ratio"])
        self.assertEqual(gate["ratio_upper_bound"], 2 / 3)
        self.assertEqual(gate["controls"]["dingo"]["median_lower_bound_s"], 450)
        report.evaluate(doc, 9)
        self.assertNotIn("ready_s", doc["summary"]["cardano-node"])
        self.assertEqual(report.render(doc).count("not ready after 450 s"), 4)

    def test_final_marrow_median_can_make_an_early_bound_inconclusive(self):
        doc = self.reports["vector-mainnet"]
        doc["limits"].update(stop_slower=True, timeout_s=900, stall_s=30)
        # Dingo's first run was faster than the two subsequent Marrow targets.
        doc["runs"][1]["times"].update(tip_s=399, fetch_s=400, query_s=400, ready_s=400)
        self.bound(doc["runs"][3])
        for index in (4, 6):
            doc["runs"][index]["times"].update(query_s=310, ready_s=310)
        self.assert_verdict(self.judge(), "sync vector-mainnet", "unproven", "lower time bound")

    def test_marrow_must_finish_ahead_of_both_controls(self):
        for control in report.CONTROLS:
            with self.subTest(never_finished=control):
                self.fresh()
                doc = self.reports["vector-mainnet"]
                doc["limits"].update(stop_slower=True, timeout_s=900, stall_s=30)
                for run in doc["runs"]:
                    if run["node"] == control:
                        run.update(ok=False, failure="stalled", times={}, checks={}, resources={})
                    elif run["round"] and run["node"] != "marrow":
                        self.bound(run)
                self.assert_verdict(self.judge(), "sync vector-mainnet", "unproven",
                                    f"control {control} is incomplete")
        self.fresh()
        for run in self.reports["prime-testnet"]["runs"]:
            if run["node"] == "marrow":
                run["times"].update(tip_s=599.0, fetch_s=600.0, query_s=600.0, ready_s=600.0)
        self.assert_verdict(self.judge(), "sync prime-testnet", "fail", "not faster than dingo")
        # Dingo takes longer than its bound at Marrow's own time, so Marrow is still faster.
        self.fresh()
        doc = self.reports["prime-testnet"]
        doc["limits"].update(stop_slower=True, timeout_s=900, stall_s=30)
        for run in doc["runs"]:
            if run["round"] and run["node"] == "dingo":
                self.bound(run, 300)
        result = self.judge()["checks"]["sync prime-testnet"]
        self.assertEqual((result["verdict"], result["lab_gate"]["ratio_upper_bound"]), ("pass", 1.0), result)

    def test_a_stop_cannot_hide_a_failure_or_replace_a_full_comparison(self):
        for case, index, change, reason in (
                ("first control", 1, lambda r: None, "invalid early stop"),
                ("Marrow", 4, lambda r: None, "invalid early stop"),
                ("no progress", 3, lambda r: r["progress"][-1].__setitem__(2, 50), "invalid early stop"),
                ("at cutoff", 3, lambda r: r["progress"][-1].__setitem__(0, 450), "invalid early stop"),
                ("too soon", 3, lambda r: r.update(ready_lower_bound_s=300), "invalid early stop"),
                ("failure", 3, lambda r: r.update(failure="exit"), "invalid early stop"),
                ("no stop", 3, lambda r: r["stop"].update(status=0), "invalid early stop"),
                ("busy host", 3, lambda r: r["resources"].update(foreign_cpu_fraction=0.051), "quiet hosts"),
                ("Dingo settings", 3, lambda r: r.update(dingo_yaml=""), "strict UTxO validation")):
            with self.subTest(case=case):
                doc = self.reports["vector-mainnet"] = sync_report("vector-mainnet")
                doc["limits"].update(stop_slower=True, timeout_s=900, stall_s=30)
                run = doc["runs"][index]
                self.bound(run)
                change(run)
                self.assert_verdict(self.judge(), "sync vector-mainnet",
                                    "fail" if case == "Dingo settings" else "unproven", reason)

    def test_a_report_that_is_not_release_evidence(self):
        def first_run(document, kind):
            return next(run for run in document["runs"] if run["node"] == kind)

        def slower(document):
            for run in document["runs"]:
                if run["node"] == "marrow":
                    run["times"].update(query_s=450.0, ready_s=450.0)  # 0.75 of Dingo, above two thirds

        def state(document):
            return first_run(document, "marrow")["checks"]["state"]

        cases = [
            (lambda d: d.update(chunks=35), "fail", "of the release point"),
            (lambda d: d["source"]["tip"].update(slot=1), "fail", "does not end at the release point"),
            (lambda d: d["source"]["utxo"].update(rows_blake2b256="00"), "fail", "UTxO set"),
            (lambda d: d["nodes"]["marrow"].update(sha256=sha256(b"x")), "fail", "another bin/marrow"),
            (lambda d: d["nodes"]["marrow"]["libraries"].clear(), "fail", "libraries are not those"),
            (lambda d: d["nodes"]["marrow"].pop("libraries"), "unproven", "does not record the libraries"),
            (lambda d: d["limits"].update(link="loopback"), "fail", "machine of the candidate"),
            (lambda d: d["source"].update(host=dict(d["host"])), "fail", "one machine"),
            (lambda d: d["host"].clear(), "unproven", "not both identified"),
            (lambda d: d["source"]["host"].update(id="0" * 32), "unproven", "not both identified"),
            (lambda d: d["nodes"]["cardano-node"].update(binary="/home/builder/cardano-node"),
             "fail", "pinned build"),
            (lambda d: d["nodes"]["dingo"].update(binary=pinned("dingo-0.103.2", "0" * 64, "dingo")),
             "fail", "pinned build"),
            (lambda d: d["nodes"]["cardano-node"].update(version="cardano-node 10.5.3 - different revision"),
             "fail", "pinned build"),
            (lambda d: d["nodes"]["dingo"].update(version="v0.103.2 (commit other)"),
             "fail", "pinned build"),
            (slower, "fail", "ratio"),
            (lambda d: d["runs"].pop(), "unproven", "run order is incomplete"),
            (lambda d: first_run(d, "marrow").update(ok=False, failure="stalled"), "fail", "runs failed"),
            (lambda d: state(d).update(UTxO="different"), "fail", "UTxO: different"),
            (lambda d: state(d).pop("UTxO"), "fail", "UTxO not compared"),
            (lambda d: first_run(d, "marrow")["checks"]["ready_state"].pop("epoch"), "fail", "before the forced stop"),
            (lambda d: first_run(d, "marrow")["times"].update(ready_s=100.0), "fail", "inconsistent sync"),
            (lambda d: first_run(d, "marrow")["checks"]["utxo"].update(outputs=0), "fail", "recovered output set"),
            (lambda d: first_run(d, "marrow")["checks"]["serving"].update(blockfetch_blocks=0), "fail", "block samples"),
            (lambda d: first_run(d, "marrow")["stop"].update(status=-9), "fail", "orderly stop"),
            (lambda d: state(d).update({"genesis config": "different"}), "fail", "genesis config: different"),
            (lambda d: first_run(d, "dingo").update(dingo_yaml=reference.DINGO_CONFIG), "fail",
             "strict UTxO validation"),
            (lambda d: d["runs"].reverse(), "fail", "planned order"),
            (lambda d: d["source"].update(node="cardano-node 10.5.2"), "fail", "the source is not"),
            (lambda d: d["work"].clear(), "fail", "blocks measured"),
            (lambda d: d["work"]["Conway"].update(transactions=0), "fail", "transactions measured"),
            (lambda d: d.pop("harness"), "unproven", "no hashes of the lab files"),
            (lambda d: d["harness"].update({"tools/sync/probe.py": "00" * 32}), "fail", "different lab revision"),
            (lambda d: d["work"]["Conway"].update(redeemers=0), "fail", "redeemers measured"),
            (lambda d: d["work"]["Conway"].update(collateral_transactions=1), "fail", "collateral_transactions measured"),
            (lambda d: d["work"]["Conway"].pop("redeemers"), "unproven", "no complete count of redeemers"),
            (lambda d: d.pop("limits"), "fail", "unreadable"),
        ]
        for change, verdict, reason in cases:
            with self.subTest(reason=reason):
                self.fresh()
                change(self.reports["vector-mainnet"])
                self.assert_verdict(self.judge(), "sync vector-mainnet", verdict, reason)

    def test_a_release_run_has_no_environment_overrides(self):
        # bench.py takes them with --env; the shipped images set none of them. The positive test
        # has the one variable that the candidate needs, MARROW_CACHE.
        cases = [("marrow", "BLOOD_THREADS", "8"), ("marrow", "LD_LIBRARY_PATH", "/lab/lib"),
                 ("marrow", "LD_PRELOAD", "/lab/x.so"), ("cardano-node", "GHCRTS", "-N8"),
                 ("dingo", "GOGC", "10")]
        for kind, name, value in cases:
            with self.subTest(kind=kind, name=name):
                self.fresh()
                self.reports["vector-mainnet"]["nodes"][kind]["env"][name] = value
                self.assert_verdict(self.judge(), "sync vector-mainnet", "fail", name)

    def test_each_profile_needs_one_report(self):
        del self.reports["prime-testnet"]
        self.assert_verdict(self.judge(), "sync prime-testnet", "unproven", "no sync report")
        self.reports["prime-testnet"] = sync_report("prime-testnet")
        self.reports["another attempt"] = sync_report("vector-mainnet")
        self.assert_verdict(self.judge(), "sync vector-mainnet", "fail", "only the release report")

    def test_exit_status(self):
        def status(reports, relay=True):
            builds = ["--build", str(self.work / "first"), "--build", str(self.work / "second")]
            options = [option for path in reports for option in ("--report", str(path))]
            if relay:
                options += ["--qualification", str(self.work / "qualification")]
                options += [option for path in self.migration_files() for option in ("--migration", str(path))]
            with contextlib.redirect_stdout(io.StringIO()) as output:
                code = evidence.main(["check", *builds, *options])
            return code, json.loads(output.getvalue())["verdict"]

        complete = self.report_files()
        self.assertEqual(status(complete), (0, "pass"))
        self.assertEqual(status(complete, relay=False), (2, "unproven"))
        self.assertEqual(status(complete[1:]), (2, "unproven"))
        complete[0].write_text("{")
        self.assertEqual(status(complete), (1, "fail"))

    def test_record_keeps_only_the_outputs_of_its_own_build(self):
        checkout = self.work / "checkout"
        write(checkout / "Makefile", b'image:\n\t@mkdir -p .build/bundle .build/image\n'
              b'\t@cp "$(FROM)"/*.tar.gz .build/bundle/\n'
              b'\t@cp "$(FROM)"/*.tar "$(FROM)"/images.json "$(FROM)"/SHA256SUMS .build/image/\n')
        for name in evidence.INPUTS[1:]:
            write(checkout / name, b"")
        write(checkout / ".build/bundle/earlier.tar.gz", b"an earlier output")
        with mock.patch.dict(os.environ, {"FROM": str(self.work / "first")}):
            evidence.record(self.work / "recorded", checkout)
        written = json.loads((self.work / "recorded/build.json").read_bytes())
        self.assertEqual(written["host"], nodes.machine())
        for key in ("id", "boot_id"):
            self.assertRegex(written["host"][key], r"^[0-9a-f]{64}$")
        self.assertEqual(set(written["files"]),
                         {path.name for path in (self.work / "first").iterdir()} - {"build.json"})
        # The checker takes only a record of the pinned inputs of its own checkout.
        self.assert_verdict(self.judge(("recorded", "second")), "build 1", "fail", "pinned inputs")
        with self.assertRaises(image.Failure):
            evidence.record(self.work / "recorded", checkout)


if __name__ == "__main__":
    unittest.main()
