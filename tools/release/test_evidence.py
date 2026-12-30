"""Eligibility must not pass on wrong or missing evidence:
python3 -m unittest discover -s tools/release

bundle.py and image.py write the build outputs; only the Ubuntu base layer and the network files
of the image are stand-ins."""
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
from evidence import image, nodes, probe, reference, report

MANIFEST = json.loads(reference.MANIFEST.read_bytes())
POINTS = evidence.release_points()
MARROW, LIBRARY = b"marrow", b"plutus"
SECONDS = {"cardano-node": 900.0, "dingo": 600.0, "marrow": 300.0}
BUNDLE_LAYER = image.bundle_layer


def sha256(data):
    return hashlib.sha256(data).hexdigest()


HOSTS = {name: {"id": sha256(f"machine of {name}".encode()), "boot_id": sha256(f"boot of {name}".encode())}
         for name in ("build-0", "build-1", "bench", "source")}


def write(path, data, mode=0o644):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    path.chmod(mode)


def build(folder, host, marrow=MARROW, layer=BUNDLE_LAYER):
    """The outputs of one `make image` and its record, in folder/outputs."""
    stage = folder / f"marrow-0.1.0-dev-{image.bundle.PLATFORM}"
    write(stage / "bin/marrow", marrow, 0o755)
    write(stage / "lib/libmarrow_plutus.so", LIBRARY)
    write(stage / "share/marrow/manifest.json", reference.MANIFEST.read_bytes())
    write(stage / "share/marrow/bundle.json", json.dumps(
        {"name": "marrow", "version": "0.1.0-dev", "platform": image.bundle.PLATFORM, "requires": {},
         "profiles": [entry["name"] for entry in MANIFEST["profiles"]]}).encode())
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
             "marrow": {"binary": "/lab/marrow/bin/marrow", "sha256": sha256(MARROW), "version": "marrow 0.1.0-dev",
                        "libraries": {"libmarrow_plutus.so": sha256(LIBRARY)}}}
    commit = next(entry["commit"] for entry in MANIFEST["releases"] if entry["node"] == release)
    specs["cardano-node"]["version"] = f"cardano-node {release} - linux-x86_64\ngit rev {commit}"
    specs["dingo"]["version"] = "v0.103.3 (commit 1e97487)"
    for kind, spec in specs.items():
        spec["env"] = {"MARROW_CACHE": "/lab/cache"} if kind == "marrow" else {}
    order = report.orders(list(specs), 3)
    runs = []
    for turn, row in enumerate(order):
        for position, kind in enumerate(row):
            runs.append({
                "sequence": len(runs), "round": turn, "position": position, "node": kind, "ok": True,
                "argv": [specs[kind]["binary"], "run"],
                "times": {"tip_s": SECONDS[kind], "ready_s": SECONDS[kind], "recovered_s": 1.0},
                "resources": {"cpu_s": 1.0, "rss_peak_bytes": 1, "written_bytes": 1, "data_bytes": 1,
                              "memory_limit": True, "oom_kills": 0, "remote_sessions": 1,
                              "source_cpu_fraction": 0.1, "foreign_cpu_fraction": 0.0},
                "checks": {"state": dict.fromkeys(probe.STRICT, "exact"),
                           "serving": {"chainsync_headers": point["height"], "blockfetch_blocks": 1}},
                **({"dingo_yaml": reference.DINGO_CONFIG + nodes.DINGO_STRICT} if kind == "dingo" else {})})
    return {"schema": "marrow-sync-bench/1", "network": network, "chunks": point["chunks"],
            "source": {"node": f"cardano-node {release}", "tip": {**point["tip"], "era": point["era"]},
                       "utxo": {"outputs": point["outputs"], "rows_blake2b256": point["utxo_blake2b256"]},
                       "host": dict(HOSTS["source"])},
            "work": {point["era"]: {"blocks": point["height"]}}, "host": dict(HOSTS["bench"]),
            "limits": {"candidate_cpus": [0], "source_cpus": [1], "harness_cpus": [1], "link": "wireguard",
                       "filesystem": "ext4"},
            "tracing": "quiet", "state_check": "full", "nodes": specs, "order": order, "runs": runs}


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

    def setUp(self):
        self.fresh()

    def fresh(self):
        """A private copy of the build folders, and new reports."""
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.work = Path(temporary.name)
        for name, outputs in self.builds.items():
            shutil.copytree(outputs, self.work / name)
        self.reports = {network: sync_report(network) for network in POINTS}

    def report_files(self):
        paths = []
        for name, document in self.reports.items():
            paths.append(self.work / f"{name}.json")
            paths[-1].write_text(json.dumps(document))
        return paths

    def judge(self, builds=("first", "second")):
        return evidence.check([self.work / name for name in builds], self.report_files())

    def assert_verdict(self, result, check, verdict, reason):
        entry = result["checks"][check]
        self.assertEqual((result["verdict"], entry["verdict"]), (verdict, verdict), entry)
        self.assertIn(reason, " / ".join(entry["failures"] + entry["missing"]))

    def test_complete_evidence_is_eligible_and_awards_no_release(self):
        result = self.judge()
        self.assertEqual(result["verdict"], "pass", json.dumps(result["checks"], indent=1))
        self.assertTrue(result["release"].startswith("not awarded"))
        self.assertEqual(result["artifact"]["marrow_sha256"], sha256(MARROW))
        self.assertEqual(self.judge(), result)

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

        pair = ("first", "second")
        cases = [
            (record_as(HOSTS["build-0"]), pair, "reproducibility", "fail", "one machine"),
            (record_as(HOSTS["build-0"] | {"boot_id": sha256(b"after a reboot")}), pair, "reproducibility",
             "fail", "one machine"),
            (other_toolchain, pair, "build 2", "fail", "pinned inputs"),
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

    def test_a_report_that_is_not_release_evidence(self):
        def first_run(document, kind):
            return next(run for run in document["runs"] if run["node"] == kind)

        def slower(document):
            for run in document["runs"]:
                if run["node"] == "marrow":
                    run["times"]["ready_s"] = 450.0  # 0.75 of Dingo, above two thirds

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
            (lambda d: first_run(d, "dingo").update(dingo_yaml=reference.DINGO_CONFIG), "fail",
             "strict UTxO validation"),
            (lambda d: d["runs"].reverse(), "fail", "planned order"),
            (lambda d: d["source"].update(node="cardano-node 10.5.2"), "fail", "the source is not"),
            (lambda d: d["work"].clear(), "fail", "blocks measured"),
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
        def status(reports):
            builds = ["--build", str(self.work / "first"), "--build", str(self.work / "second")]
            options = [option for path in reports for option in ("--report", str(path))]
            with contextlib.redirect_stdout(io.StringIO()) as output:
                code = evidence.main(["check", *builds, *options])
            return code, json.loads(output.getvalue())["verdict"]

        complete = self.report_files()
        self.assertEqual(status(complete), (0, "pass"))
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
