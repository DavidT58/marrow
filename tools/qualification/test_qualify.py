"""Tests of qualify.py: python3 -m unittest discover -s tools/qualification"""
import contextlib
import io
import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest import mock

import qualify
from qualify import matrix, ogmios

MANIFEST = json.loads(qualify.reference.MANIFEST.read_bytes())
HARNESS = qualify.harness()
TIP = {"slot": 42, "hash": "ab" * 32, "block": 7, "era": "Shelley"}
CHAIN = {"network": 0, "pools": [], "credentials": [], "outputs": [], "addresses": [],
         "dreps": [], "cold": [], "hot": [], "actions": []}
RUN = ("vector-testnet", "run")
SERVE = ("vector-testnet", "serve")


def build(folder, binary=b"marrow"):
    (folder / "bin").mkdir(parents=True)
    (folder / "bin/marrow").write_bytes(binary)
    (folder / "bin/marrow").chmod(0o755)
    (folder / "lib").mkdir()
    (folder / "lib/libmarrow_plutus.so").write_bytes(b"plutus")
    return qualify.candidate(folder)


def matrix_document(network, pins, mode):
    """What matrix.py writes when every probe of the release matches."""
    spec = matrix.RELEASES[pins["node"]]
    native = set(spec.versions)
    offered = native | {23} if mode == "serve" else native
    results = []
    for v in [*matrix.OFFERS, None]:
        def reply(versions):
            raw = matrix.handshake_bytes(versions, v, pins["network_magic"])
            return {"status": "ok", "reply": raw.hex()}
        stock, target = reply(native), reply(offered)
        results.append({"group": "handshake", "name": "query" if v is None else f"v{v}",
                        "reference": stock, "target": target,
                        "verdict": "match" if stock == target else "serve-offer"})
    for version in sorted(spec.versions):
        results += [{"version": version, "group": "acquire", "name": name, "verdict": "match"}
                    for name, _ in matrix.acquisitions(version, [TIP["slot"], bytes(32)], None)]
        results += [{"version": version, "group": probe.group, "name": probe.name,
                     "tag": probe.tag, "verdict": "match"} for probe in
                    matrix.probes(spec, version, matrix.ERAS.index(TIP["era"]), CHAIN, False)]
    return {"network": network, "mode": "compare", "release": pins["node"],
            "target_mode": mode, "versions": {"reference": sorted(native), "target": sorted(offered)},
            "magic": pins["network_magic"], "point": {"slot": TIP["slot"], "hash": TIP["hash"]},
            "era": TIP["era"], "probed_versions": sorted(spec.versions), "results": results}


def client_document(network, mode):
    def probe(client, name, stock="ok"):
        return {"client": client, "probe": name, "stock": stock, "target": stock,
                "verdict": "PASS", "target_n2c": [["handshake accept 16"]]}

    return {"profile": network, "tip": TIP, "ogmios": ogmios.OF_NETWORK[network],
            "target_pool_limit": 1_048_576 if mode == "serve" else None, "errors": [],
            "cardano_cli": {"cli": "10.0.0.0"}, "absent": [], "data": [], "not_probed": {},
            "probes": [probe("ogmios", "queryLedgerState/tip"),
                       probe("ogmios", "queryLedgerState/constitution", "unavailable"),
                       probe("cli", "query tip"), probe("cli", "conway query treasury")]}


def modern_document(network, pins):
    probes = []

    def add(client, name, compared="converted-stock"):
        probes.append({"client": client, "probe": name, "compared": compared,
                       "target": "accepts 23" if name == "handshake" else "ok",
                       "verdict": "PASS", "message": ""})

    add("raw", "handshake", "derived")
    for p in matrix.probes(matrix.RELEASES["11.2.4"], 23, matrix.ERAS.index(TIP["era"]), CHAIN, False):
        add("raw", f"{p.group}/{p.name}")
    for name in ("query tip", "query slot-number", "query era-history", "query protocol-parameters",
                 "query tx-mempool info"):
        add("cli", name)
    for name in ("queryNetwork/tip", "queryLedgerState/tip", "queryLedgerState/eraSummaries",
                 "queryLedgerState/protocolParameters", "acquired tip point", "mempool",
                 "chainsync rollback", "http queryLedgerState/tip"):
        add("ogmios", name)
    return {"schema": "marrow-modern-clients/1", "profile": network, "tip": TIP,
            "stock_version": max(matrix.RELEASES[pins["node"]].versions), "target_pool_limit": 1_048_576,
            "binaries": {"cli": "11" * 32, "ogmios": "22" * 32}, "ogmios": "6.15.0",
            "cardano_cli": {"cli": "11.7.0.0"}, "negotiation": {c: [23] for c in ("raw", "cli", "ogmios")},
            "probes": probes, "totals": {"PASS": len(probes)}, "errors": [], "limitations": [],
            "absent": [], "data": [], "not_probed": {}}


def relay_log(network, mode, name):
    """The check lines of tests/relay.py."""
    samples = "stock block samples match over N2N 14, 8 blocks"
    lines = [f"origin to block {TIP['block']} in 1.00 s", samples,
             "12 exact local answers at version 16",
             *(["stock downstream reached the same hash through Marrow alone"]
               if name == "raw" else []),
             *(["network sync counters {}"] if mode == "serve" else []), samples,
             f"{mode} passed pinned read, topology reload, cold restart, SIGTERM and SIGINT"]
    return "".join(f"{network}: {line}\n" for line in lines)


def case(out, key, candidate, host="build-0", change=None):
    """A recorded case that passes, unless `change` alters its files or record first."""
    network, mode = key
    folder = out / network / mode
    folder.mkdir(parents=True)
    pins = qualify.profile(MANIFEST, network)
    files = {
        "reference.log": "reference: ready\n",
        "reference.json": {"run_id": "one", "network": network, "chunks": 3,
                           "node_release": pins["node"], "magic": pins["network_magic"],
                           "tip": TIP, "binaries": {}, "prefix": {"00000.chunk": "11" * 32}},
        "passes.json": {name: {"status": 0, "seconds": 1.0} for name in qualify.PASSES},
        **{f"{name}.log": relay_log(network, mode, name) for name in qualify.PASSES},
        "matrix.json": matrix_document(network, pins, mode),
        "clients.json": client_document(network, mode),
    }
    if mode == "serve" and not network.startswith("cardano-"):
        files["modern.json"] = modern_document(network, pins)
        files["reference.json"]["modern_binaries"] = dict(files["modern.json"]["binaries"])
    record = {"schema": qualify.CASE_SCHEMA, "network": network, "mode": mode, "run_id": "one",
              "host": host, "candidate": candidate, "harness": HARNESS, "profile": pins,
              "chunks": 3, "reference_status": 0, "preflight": []}
    if change:
        change(files, record)
    for name, value in files.items():
        (folder / name).write_text(value if isinstance(value, str) else json.dumps(value))
    qualify.seal(folder, record)
    return folder


def differ(files, record):
    entry = next(e for e in files["matrix.json"]["results"] if e["group"] == "ledger")
    entry["verdict"] = "differ"


class Cases(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.build = build(self.root / "build")
        self.out = self.root / "out"

    def full(self, out=None, skip=()):
        for network in qualify.NETWORKS:
            for mode in qualify.MODES:
                if (network, mode) not in skip:
                    case(out or self.out, (network, mode), self.build)

    def report(self, *folders):
        """The exit status, the cases by key and the report of `qualify.py report`."""
        out = self.root / "report"
        with contextlib.redirect_stdout(io.StringIO()):
            status = qualify.main(["report", *map(str, folders or [self.out]), "--out", str(out),
                                   "--candidate-digest", self.build["digest"]])
        report = json.loads((out / "report.json").read_bytes())
        return status, {(c["network"], c["mode"]): c for c in report["cases"]}, report

    def rejected(self, report):
        return {str(Path(entry["record"]).parent.relative_to(self.out)): entry["reason"]
                for entry in report["rejected"]}

    def test_twelve_passing_cases_pass_and_a_missing_one_does_not(self):
        self.full()
        status, cases, report = self.report()
        self.assertEqual((status, report["status"], len(cases)), (0, "pass", 12),
                         report["rejected"])
        shutil.rmtree(self.out / "cardano-mainnet/serve")
        status, cases, report = self.report()
        self.assertEqual((status, report["status"]), (2, "incomplete"))
        self.assertEqual(cases["cardano-mainnet", "serve"]["status"], "missing")

    def test_a_difference_is_a_failure_and_a_lost_reference_is_unavailable(self):
        def no_reference(files, record):
            record["reference_status"] = 125
            files["reference.log"] = "reference: failed: the port is busy\n"

        case(self.out, SERVE, self.build, change=no_reference)
        status, cases, _ = self.report()
        self.assertEqual((status, cases[SERVE]["status"]), (2, "unavailable"))
        self.assertIn("the port is busy", cases[SERVE]["reasons"][0])
        case(self.out, RUN, self.build, change=differ)
        status, cases, _ = self.report()
        self.assertEqual((status, cases[RUN]["status"]), (1, "fail"))
        self.assertIn("raw: 1 differ", cases[RUN]["reasons"][0])

    def test_a_version_query_client_or_check_that_did_not_run_fails(self):
        def version(files, record):
            document = files["matrix.json"]
            document["results"] = [e for e in document["results"] if e.get("version") != 20]
            document["probed_versions"].remove(20)

        def query(files, record):
            document = files["matrix.json"]
            document["results"] = [e for e in document["results"]
                                   if (e.get("version"), e.get("tag")) != (16, 7)]

        def client(files, record):
            probes = files["clients.json"]["probes"]
            files["clients.json"]["probes"] = [p for p in probes if p["client"] != "cli"]

        def clients(files, record):
            del files["clients.json"]

        def downstream(files, record):
            files["raw.log"] = files["raw.log"].replace("stock downstream", "no downstream")

        def stopped(files, record):
            files["passes.json"]["clients"]["status"] = 1

        def proxy_error(files, record):
            files["clients.json"]["errors"] = ["target proxy: disconnected"]

        keys = [(network, mode) for network in qualify.NETWORKS for mode in qualify.MODES]
        gaps = dict(zip(keys, (version, query, client, clients, downstream, stopped, proxy_error)))
        for key, change in gaps.items():
            case(self.out, key, self.build, change=change)
        status, cases, _ = self.report()
        self.assertEqual(status, 1)
        self.assertEqual({key: cases[key]["status"] for key in gaps}, dict.fromkeys(gaps, "fail"))

    def test_a_converted_client_must_run_on_v23_and_compare_the_core_answers(self):
        def not_run(files, _):
            del files["modern.json"]

        def earlier_version(files, _):
            files["modern.json"]["negotiation"]["cli"] = [20]

        def unmeasured(files, _):
            doc = files["modern.json"]
            probe = next(p for p in doc["probes"] if p["probe"] == "queryNetwork/tip")
            probe.update(verdict="UNCOMPARED", compared="none", message="no independent value")
            doc["totals"]["PASS"] -= 1
            doc["totals"]["UNCOMPARED"] = 1

        def missing_wrapper(files, _):
            doc = files["modern.json"]
            doc["probes"].remove(next(p for p in doc["probes"] if p["probe"].endswith("+cbor")))
            doc["totals"]["PASS"] -= 1

        failed = {SERVE: not_run, ("prime-mainnet", "serve"): earlier_version,
                  ("prime-testnet", "serve"): unmeasured, ("vector-mainnet", "serve"): missing_wrapper}
        for key, change in failed.items():
            case(self.out, key, self.build, change=change)
        status, cases, _ = self.report()
        self.assertEqual(status, 1)
        self.assertEqual({key: cases[key]["status"] for key in failed}, dict.fromkeys(failed, "fail"))

    def test_a_modern_receipt_binds_the_same_point_and_binary(self):
        def other_point(files, _):
            files["modern.json"]["tip"] = dict(TIP, slot=45)

        def other_cli(files, _):
            files["modern.json"]["binaries"]["cli"] = "ef" * 32

        for changed, network in ((other_point, "prime-mainnet"), (other_cli, "vector-mainnet")):
            folder = case(self.out, (network, "serve"), self.build, change=changed)
            self.assertEqual(json.loads((folder / "record.json").read_text())["status"], "unavailable")

    def test_the_summary_keeps_uncompared_results_out_of_the_pass_count(self):
        def missing_oracle(files, _):
            doc = files["modern.json"]
            probe = next(p for p in doc["probes"] if p["probe"] == "ledger/8.DebugEpochState")
            probe.update(verdict="UNCOMPARED", compared="none", message="no derivable epoch dump")
            doc["totals"]["PASS"] -= 1
            doc["totals"]["UNCOMPARED"] = 1

        folder = case(self.out, SERVE, self.build, change=missing_oracle)
        doc = json.loads((folder / "modern.json").read_text())
        count = sum(p["client"] == "raw" for p in doc["probes"])
        _, cases, _ = self.report()
        self.assertEqual(cases[SERVE]["status"], "pass")
        self.assertIn(f"{count - 1}/{count} (1 not compared)", qualify.passed(cases[SERVE]["rows"]))

    def test_an_old_client_that_cannot_name_the_tip_era_must_still_query_other_eras(self):
        tips = dict(TIP, era="Babbage")
        with mock.patch.dict(TIP, tips):
            folder = case(self.out, ("prime-testnet", "serve"), self.build)
            status, cases, _ = self.report()
            self.assertEqual((status, cases["prime-testnet", "serve"]["status"]), (2, "pass"))
            path = folder / "matrix.json"
            data = json.loads(path.read_bytes())
            data["results"] = [e for e in data["results"]
                               if (e.get("version"), e["group"]) not in ((9, "mismatch"), (13, "ledger"))]
            path.write_text(json.dumps(data))
            _, problems = qualify.raw_results(folder, "prime-testnet", "10.1.4", 3311, TIP, "serve")
            self.assertIn("raw: no v9 mismatch", problems)
            self.assertTrue(any(p.startswith("raw: no v13 ledger") for p in problems), problems)

    def test_a_different_offer_is_allowed_only_for_the_exact_serve_handshake(self):
        def fabricated(files, _):
            entry = next(e for e in files["matrix.json"]["results"] if e["name"] == "v23")
            entry["target"]["reply"] = entry["reference"]["reply"]

        def extra_version(files, _):
            files["matrix.json"]["versions"]["target"].append(23)

        def wrong_group(files, _):
            entry = next(e for e in files["matrix.json"]["results"] if e["group"] == "ledger")
            entry["verdict"] = "serve-offer"

        def swapped(files, _):
            files["matrix.json"]["target_mode"] = "serve"

        def wrong_pool(files, _):
            files["clients.json"]["target_pool_limit"] = None

        failures = {SERVE: fabricated, RUN: extra_version, ("prime-testnet", "serve"): wrong_group}
        for key, change in failures.items():
            case(self.out, key, self.build, change=change)
        case(self.out, ("prime-testnet", "run"), self.build, change=swapped)
        case(self.out, ("prime-mainnet", "serve"), self.build, change=wrong_pool)
        status, cases, report = self.report()
        self.assertEqual(status, 1)
        self.assertEqual({key: cases[key]["status"] for key in failures}, dict.fromkeys(failures, "fail"))
        self.assertEqual(set(self.rejected(report)), {"prime-testnet/run", "prime-mainnet/serve"})

    def test_records_of_another_build_harness_profile_run_or_folder_are_rejected(self):
        def tip(files, record):
            files["clients.json"]["tip"] = dict(TIP, block=8)

        def run_id(files, record):
            files["reference.json"]["run_id"] = "two"

        def harness(files, record):
            record["harness"] = {"digest": "0" * 64, "files": {}}

        def pins(files, record):
            record["profile"] = dict(record["profile"], node="10.0.0")

        case(self.out, RUN, build(self.root / "other", b"other"))
        case(self.out, SERVE, self.build, change=tip)
        case(self.out, ("vector-mainnet", "run"), self.build, change=run_id)
        case(self.out, ("vector-mainnet", "serve"), self.build, change=harness)
        case(self.out, ("prime-testnet", "run"), self.build, change=pins)
        folder = case(self.out, ("prime-mainnet", "run"), self.build)
        shutil.copytree(folder, self.out / "prime-mainnet/serve")
        status, cases, report = self.report()
        self.assertEqual(status, 2)
        self.assertEqual(set(self.rejected(report)),
                         {"vector-testnet/run", "vector-testnet/serve", "vector-mainnet/run",
                          "vector-mainnet/serve", "prime-testnet/run", "prime-mainnet/serve"})
        self.assertEqual([key for key, c in cases.items() if c["status"] != "missing"],
                         [("prime-mainnet", "run")])

    def test_changed_leftover_or_edited_results_are_rejected(self):
        changed = case(self.out, RUN, self.build)
        document = json.loads((changed / "matrix.json").read_bytes())
        (changed / "matrix.json").write_text(json.dumps(document, indent=2))

        def not_run(files, record):
            record.update(preflight=["no --source"], reference_status=None)
            files.clear()

        leftover = case(self.out, SERVE, self.build, change=not_run)
        (leftover / "matrix.json").write_text("{}")  # of an earlier run
        edited = case(self.out, ("vector-mainnet", "run"), self.build, change=differ)
        record = json.loads((edited / "record.json").read_bytes())
        (edited / "record.json").write_text(json.dumps(dict(record, status="pass", reasons=[])))
        status, cases, report = self.report()
        self.assertEqual(status, 2)
        self.assertEqual(set(self.rejected(report)),
                         {"vector-testnet/run", "vector-testnet/serve", "vector-mainnet/run"})
        self.assertEqual({c["status"] for c in cases.values()}, {"missing"})

    def test_machines_are_merged_and_must_agree_on_the_reference_inputs(self):
        first, second = self.root / "first", self.root / "second"
        self.full(first)
        case(second, RUN, self.build, "build-1", differ)
        status, cases, _ = self.report(first, second)
        self.assertEqual((status, cases[RUN]["status"]), (1, "fail"))
        self.assertEqual(cases[RUN]["hosts"], ["build-0", "build-1"])

        def other_prefix(files, record):
            files["reference.json"]["prefix"] = {"00000.chunk": "22" * 32}

        shutil.rmtree(second / "vector-testnet/run")
        case(second, RUN, self.build, "build-1", other_prefix)
        status, _, report = self.report(first, second)
        self.assertEqual((status, report["status"]), (2, "incomplete"))
        self.assertEqual([entry["record"] for entry in report["rejected"]], ["vector-testnet"])

    def test_resume_needs_the_same_build_and_blocks_and_a_rerun_keeps_no_old_result(self):
        source = self.root / "source"
        source.mkdir()
        for name in qualify.chunk_names(3):
            (source / name).write_bytes(name.encode())
        blocks = qualify.prefix_digests(source, 3)
        build(self.root / "next", b"next")

        def prefix(files, record):
            files["reference.json"]["prefix"] = blocks

        def resume(candidate):
            """A passed case, then `run --resume` of it with the build `candidate`."""
            shutil.rmtree(self.out, ignore_errors=True)
            folder = case(self.out, RUN, self.build, change=prefix)
            status = qualify.main([
                "run", "--out", str(self.out), "--network", "vector-testnet", "--mode", "run",
                "--source", f"vector-testnet={source}", "--candidate", str(candidate), "--resume"])
            return status, (folder / "matrix.json").is_file()

        # An empty cache holds no pinned Ogmios: a case that runs again is unavailable.
        cache = {"MARROW_CACHE": str(self.root / "cache")}
        with mock.patch.dict(os.environ, cache), contextlib.redirect_stdout(io.StringIO()):
            (source / "00002.primary").write_bytes(b"as the stock node rewrites it")
            self.assertEqual(resume(self.root / "build"), (0, True))
            self.assertEqual(resume(self.root / "next"), (2, False))
            (source / "00001.chunk").write_bytes(b"other blocks")
            self.assertEqual(resume(self.root / "build"), (2, False))


if __name__ == "__main__":
    unittest.main()
