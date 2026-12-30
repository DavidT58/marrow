#!/usr/bin/env python3
"""Check whether one code artifact is eligible for a release. It never awards a release.

    evidence.py record --out DIR                # on each build host, after `make fetch`
    evidence.py check --build DIR --build DIR [--report FILE]... [--out FILE]

record runs `make image`, which builds offline (tools/isolate/isolate.py), and keeps the bundle
archive, the image outputs and build.json: the machine, the digests of the pinned inputs and
offline steps of this checkout, and the output digests.

check needs two such folders from two machines with the same bytes, and one tools/sync/bench.py
report for each profile. A report must measure the release point of the profile (its longest
prefix in tools/state/points.json) against a source on another machine, run the bin/marrow and
lib/ of the build and the pinned builds of the controls, and pass the lab gate of
tools/sync/report.py, which check computes again from the runs. No run can have environment
overrides; the candidate only names the folder of its network files (MARROW_CACHE). A folder
without build.json, such as a copy of .build/, shows neither its machine nor an offline build.

Each check is pass, fail (the evidence contradicts a requirement) or unproven (evidence is
missing). Exit status: 0 pass, 1 fail, 2 unproven or a usage error. The same inputs give the same
output. Nothing is signed: the records are evidence from our own machines, not protection against
a forged file.
"""
import argparse
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zlib

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "tools" / name) for name in ("image", "sync", "reference", "state", "clients")]
import image  # noqa: E402  reads and checks a bundle archive
import nodes  # noqa: E402
import probe  # noqa: E402
import reference  # noqa: E402
import report  # noqa: E402  the lab gate

POINTS = ROOT / "tools/state/points.json"
SCHEMA = "marrow-release-evidence/1"
BUILD_SCHEMA = "marrow-build-record/2"
SYNC_SCHEMA = "marrow-sync-bench/1"
BUILD = ["make", "image"]
# The offline steps of `make image` and its pinned inputs; the bundle holds the network pins.
INPUTS = ("Makefile", "scripts/build.sh", "tools/isolate/isolate.py",  # the offline steps
          "tools/linux-amd64.sha256", "package.lock", "native/headers/Cargo.lock",  # toolchain
          "native/plutus/go.sum", "scripts/headers.sh", "scripts/plutus.sh",  # and dependencies
          "tools/release/pins.sha256", "tools/image/pins.sha256")  # packages of the outputs
# What decides a verdict; the output gives the digest of each.
RULES = ("tools/release/evidence.py", "tools/sync/bench.py", "tools/sync/nodes.py",
         "tools/sync/report.py", "tools/sync/probe.py", "tools/state/points.json",
         "fixtures/profiles/manifest.json", "tools/image/pins.sha256")
NOT_AWARDED = ("not awarded: this checks only the code artifact and its sync evidence; ROADMAP M6 "
               "also requires M1 to M5, an upgrade and rollback rehearsal and a release decision")
EXIT = {"pass": 0, "fail": 1, "unproven": 2}
DIGEST = re.compile(r"[0-9a-f]{64}")  # a host identity as nodes.machine() writes it, never raw
# What a damaged or foreign input raises while it is read.
UNREADABLE = (image.Failure, AssertionError, AttributeError, EOFError, IndexError, KeyError,
              OSError, TypeError, ValueError, tarfile.TarError, zlib.error)


class Findings:
    """One check: what contradicts a requirement, and what no evidence shows."""

    def __init__(self):
        self.failures, self.missing = [], []

    def require(self, condition, failure):
        if not condition:
            self.failures.append(failure)

    def unreadable(self, error):
        self.failures.append(f"unreadable: {type(error).__name__}: {error}")

    def result(self, **facts):
        verdict = "fail" if self.failures else "unproven" if self.missing else "pass"
        return {"verdict": verdict, "failures": list(dict.fromkeys(self.failures)),
                "missing": list(dict.fromkeys(self.missing)), **facts}


def separate(findings, first, second, what):
    """Two hosts are two machines only if the machine id and the boot id differ: a reboot keeps
    the first, a second container keeps the second."""
    ids = [((first or {}).get(key), (second or {}).get(key)) for key in ("id", "boot_id")]
    if not all(isinstance(value, str) and DIGEST.fullmatch(value) for pair in ids for value in pair):
        findings.missing.append(f"{what} are not both identified by machine id and boot id digests")
    else:
        findings.require(all(one != other for one, other in ids), f"{what} are one machine")


# Builds.

def build_inputs(root=ROOT):
    return {name: image.bundle.digest(root / name) for name in INPUTS}


def write_record(folder, host, root=ROOT):
    """build.json of a folder with the outputs of one `make image` on `host`."""
    files = {path.name: image.bundle.digest(path) for path in sorted(folder.iterdir())
             if path.name != "build.json"}
    document = {"schema": BUILD_SCHEMA, "command": " ".join(BUILD), "inputs": build_inputs(root),
                "host": host, "files": files}
    (folder / "build.json").write_text(json.dumps(document, indent=1) + "\n")


def record(out, root=ROOT):
    """Build offline, then keep the outputs and the record of this machine in the new folder `out`."""
    if out.exists():
        raise image.Failure(f"{out} exists")
    built = root / ".build"
    for name in ("bundle", "image"):  # bundle.py and image.py replace these too; no old output stays
        shutil.rmtree(built / name, ignore_errors=True)
    subprocess.run(BUILD, cwd=root, check=True)
    [archive] = (built / "bundle").glob("*.tar.gz")
    [packed] = (built / "image").glob("*.tar")
    out.mkdir(parents=True)
    for path in (archive, packed, built / "image/images.json", built / "image/SHA256SUMS"):
        shutil.copyfile(path, out / path.name)
    write_record(out, nodes.machine(), root)


def check_bundle(findings, facts, archive, manifest):
    files = image.read_bundle(archive)  # one tree that its SHA256SUMS describes
    info = json.loads(files["share/marrow/bundle.json"][1])
    findings.require((info["name"], info["platform"]) == ("marrow", image.bundle.PLATFORM),
                     f"not a {image.bundle.PLATFORM} bundle of Marrow")
    findings.require(files.get("share/marrow/manifest.json", (None, None))[1]
                     == reference.MANIFEST.read_bytes(), "built with other network pins than this checkout")
    findings.require(info["profiles"] == [entry["name"] for entry in manifest["profiles"]],
                     f"the bundle has the profiles {info['profiles']}")
    facts.update(version=info["version"], archive=image.bundle.digest(archive),
                 marrow=hashlib.sha256(files["bin/marrow"][1]).hexdigest(),
                 payload={path: (mode, hashlib.sha256(data).hexdigest()) for path, (mode, data) in files.items()})
    return files


def installed(layers):
    """path -> (mode, bytes) of what the image layers put below /opt/marrow."""
    files = {}
    for data in layers:
        with tarfile.open(fileobj=io.BytesIO(data)) as tar:
            for member in tar:
                if member.name.startswith(f"{image.PREFIX}/") and not member.isdir():
                    content = tar.extractfile(member).read() if member.isreg() else member.linkname
                    files[member.name.removeprefix(f"{image.PREFIX}/")] = (member.mode, content)
    return files


def check_images(findings, facts, folder, files):
    """The image outputs describe each other, and both images hold exactly the bundle."""
    listed, sums = folder / "images.json", folder / "SHA256SUMS"
    packed = folder / f"marrow-{facts['version']}-linux-amd64-oci.tar"
    if not all(path.is_file() for path in (listed, sums, packed)):
        findings.missing.append("no complete output of tools/image/image.py build")
        return
    images = json.loads(listed.read_bytes())
    described = dict(reversed(line.split("  ", 1)) for line in sums.read_text().splitlines())
    actual = {path.name: image.bundle.digest(path) for path in (listed, packed)}
    findings.require(described == actual, "SHA256SUMS does not describe the image outputs")
    findings.require((images["version"], images["bundle"]["sha256"]) == (facts["version"], facts["archive"]),
                     "the images are of another bundle")
    findings.require(images["pins_sha256"] == image.bundle.digest(image.PINS),
                     "the images are of other package pins than this checkout")
    # By path: tools/release/smoke.py has the same module name.
    spec = importlib.util.spec_from_file_location("image_smoke", ROOT / "tools/image/smoke.py")
    smoke = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(smoke)
    with tempfile.TemporaryDirectory() as directory:
        layout = Path(directory)
        with tarfile.open(packed) as tar:
            tar.extractall(layout, filter="data")
        loaded = smoke.load(layout)  # every digest, size and diff_id
        manifests = {}
        for descriptor in json.loads((layout / "index.json").read_bytes())["manifests"]:
            ref = descriptor["annotations"]["org.opencontainers.image.ref.name"]
            mode = ref.rsplit("-", 1)[1]
            manifests[mode] = descriptor["digest"]
            manifest = json.loads((layout / "blobs/sha256" / descriptor["digest"].split(":")[1]).read_bytes())
            named = images["images"][mode]
            findings.require(
                (ref, descriptor["digest"], manifest["config"]["digest"],
                 [layer["digest"] for layer in manifest["layers"]])
                == (named["ref"], named["manifest"], named["config"], [layer["digest"] for layer in named["layers"]]),
                f"images.json does not describe the {mode} image")
            _, config, layers = loaded[mode]
            labels = config["Labels"]
            findings.require((labels.get("marrow.bundle.sha256"), labels.get("org.opencontainers.image.version"))
                             == (facts["archive"], facts["version"]), f"the {mode} image names another bundle")
            findings.require(installed(layers) == files, f"the {mode} image does not hold the bundle's files")
    facts.update(images=images["images"], manifests=manifests, oci=actual[packed.name])


def check_record(findings, facts, folder, names):
    path = folder / "build.json"
    if not path.is_file():
        findings.missing.append("no build.json: neither the build machine nor an offline build is shown")
        return
    document = json.loads(path.read_bytes())
    findings.require((document["schema"], document["command"], document.get("inputs"))
                     == (BUILD_SCHEMA, " ".join(BUILD), build_inputs()),
                     "build.json is not of the pinned inputs and offline steps of this checkout")
    held = {name: image.bundle.digest(folder / name) for name in names if (folder / name).is_file()}
    findings.require(document["files"] == held, "build.json records other files than the folder holds")
    facts["host"] = {key: document["host"][key] for key in ("id", "boot_id")}


def read_build(folder, manifest):
    """(findings, facts) of the output folder of one build. The facts are what both builds must
    agree on and what a benchmark must have run."""
    findings, facts = Findings(), {}
    try:
        archives = sorted(folder.glob("*.tar.gz"))
        if len(archives) != 1:
            findings.missing.append(f"{len(archives)} bundle archives, not one")
        else:
            files = check_bundle(findings, facts, archives[0], manifest)
            check_images(findings, facts, folder, files)
            check_record(findings, facts, folder, (archives[0].name, "images.json", "SHA256SUMS",
                                                   f"marrow-{facts['version']}-linux-amd64-oci.tar"))
    except UNREADABLE as error:
        findings.unreadable(error)
    return findings, facts


def check_pair(builds):
    """Two builds on two machines give the same artifact."""
    findings = Findings()
    if len(builds) != 2:
        findings.missing.append("two readable builds")
        return findings
    first, second = builds
    separate(findings, first.get("host"), second.get("host"), "the two build hosts")
    differ = sorted(path for path in first["payload"].keys() | second["payload"].keys()
                    if first["payload"].get(path) != second["payload"].get(path))
    findings.require(not differ, f"the payloads differ: {', '.join(differ[:10])}")
    findings.require(first["version"] == second["version"], "the versions differ")
    findings.require(first["archive"] == second["archive"], "the bundle archives differ")
    if "images" not in first or "images" not in second:
        findings.missing.append("the image outputs of both builds")
    else:
        findings.require((first["images"], first["oci"]) == (second["images"], second["oci"]),
                         "the images differ")
    return findings


# Sync evidence.

def release_points():
    """network -> its longest pinned point."""
    points = json.loads(POINTS.read_bytes())["points"]
    return {point["network"]: point for point in sorted(points, key=lambda point: point["chunks"])}


def check_point(findings, document, point, release):
    """The report measured the release point against the release of the profile."""
    source = document["source"]
    findings.require(document["chunks"] == point["chunks"],
                     f"{document['chunks']} chunks, not the {point['chunks']} of the release point")
    findings.require(source["node"] == f"cardano-node {release}", f"the source is not cardano-node {release}")
    findings.require(source["tip"] == {**point["tip"], "era": point["era"]},
                     "the source does not end at the release point")
    blocks = sum(era["blocks"] for era in document["work"].values())
    findings.require(blocks == point["height"],
                     f"{blocks} blocks measured, not the {point['height']} of the release point")
    if utxo := source.get("utxo"):
        findings.require((utxo["outputs"], utxo["rows_blake2b256"])
                         == (point["outputs"], point["utxo_blake2b256"]),
                         "the UTxO set of the source is not that of the release point")
    else:
        findings.missing.append("no UTxO commitment of the source")


def check_candidate(findings, spec, builds):
    """The benchmark ran the artifact: its bin/marrow and the libraries that it loads."""
    libraries = spec.get("libraries")
    if libraries is None:
        findings.missing.append("the report does not record the libraries of the candidate (bench.py)")
    if not builds:
        findings.missing.append("no build to compare the candidate with")
    for facts in builds:
        findings.require(spec["sha256"] == facts["marrow"], "the benchmark ran another bin/marrow than the build")
        findings.require(spec["version"] == f"marrow {facts['version']}", f"the candidate is {spec['version']!r}")
        if libraries is not None:
            bundled = {path.removeprefix("lib/"): digest for path, (_, digest) in facts["payload"].items()
                       if path.startswith("lib/")}
            findings.require(libraries == bundled, "the candidate libraries are not those of the build")
    check_settings(findings, "the candidate", spec["env"].keys() - {"MARROW_CACHE"})  # its network files


def check_settings(findings, who, changed):
    """A measurement shows the shipped behavior only without settings in its environment."""
    findings.require(not changed, f"{who} ran with {', '.join(sorted(changed))}, not with its default settings")


def check_control(findings, kind, spec, manifest, release):
    """A baseline is the pinned build with its default settings: reference.py unpacks each pinned
    archive into a folder named for its digest, and bench.py runs the control from there."""
    if kind == "dingo":
        name, digest = "dingo-0.103.3", reference.DINGO_SHA256
        matches = spec["version"].startswith("v0.103.3 ")
    else:
        name, digest = f"cardano-node-{release}", reference.release(manifest, release)["sha256"]
        commit = next(item["commit"] for item in manifest["releases"] if item["node"] == release)
        matches = (spec["version"].startswith(f"cardano-node {release} ")
                   and spec["version"].rstrip().endswith(f"git rev {commit}"))
    path = Path(spec["binary"])
    findings.require(matches and path.name == kind and path.parent.name == f"{name}-{digest[:8]}",
                     f"the {kind} control did not run from the pinned build")
    check_settings(findings, f"the {kind} control", spec["env"].keys())


def unverified(run, spec, blocks):
    """Why a successful run does not show what bench.py checks."""
    kind, checks = run["node"], run["checks"]
    required = probe.CORE if kind == "dingo" else probe.STRICT
    problems = [f"{name} not compared" for name in required if name not in checks["state"]]
    problems += probe.state_problems(checks["state"], kind)
    if checks["serving"]["chainsync_headers"] != blocks:
        problems.append("did not serve the whole chain")
    if not {"ready_s", "recovered_s"} <= run["times"].keys():
        problems.append("no ready and recovery time")
    if run["argv"][0] != spec["binary"]:
        problems.append("ran another program than the recorded one")
    if run["resources"].get("oom_kills"):
        problems.append("out-of-memory kills")
    if kind == "dingo" and nodes.DINGO_STRICT not in run["dingo_yaml"]:
        problems.append("no historical and strict UTxO validation")
    return problems


def check_runs(findings, document):
    runs = document["runs"]
    planned = [(turn, position, kind) for turn, row in enumerate(document["order"])
               for position, kind in enumerate(row)]
    findings.require([run["sequence"] for run in runs] == list(range(len(runs)))
                     and [(run["round"], run["position"], run["node"]) for run in runs] == planned[:len(runs)],
                     "the runs are not in the planned order")
    blocks = sum(era["blocks"] for era in document["work"].values())
    for run in runs:
        if run["ok"]:  # the lab gate judges a failed run
            problems = unverified(run, document["nodes"][run["node"]], blocks)
            findings.require(not problems, f"run {run['sequence']} ({run['node']}): {'; '.join(problems)}")


def check_gate(findings, document):
    """The lab gate of report.py, computed again from the runs."""
    planned = sum(map(len, document["order"]))
    gate = report.evaluate(json.loads(json.dumps(document)), planned)["lab_gate"]
    reasons = [f"lab gate: {reason}" for reason in gate["reasons"]]
    if gate["verdict"] == "fail":
        findings.failures += reasons
    elif gate["verdict"] == "unproven":
        findings.missing += reasons
    # "controls" explains an exclusion (ROADMAP "Genesis sync").
    return {key: gate[key] for key in ("verdict", "control", "controls", "ratio", "threshold")}


def check_report(findings, document, profile, manifest, builds):
    """One report for `profile` and the artifact; returns its lab gate."""
    release = profile["reference"]["node"]
    check_point(findings, document, release_points()[profile["name"]], release)
    if document["limits"].get("link") != "wireguard":
        findings.failures.append("the source peer ran on the machine of the candidate")
    else:
        separate(findings, document["host"], document["source"].get("host"), "the source and candidate hosts")
    for kind, spec in document["nodes"].items():
        if kind == "marrow":
            check_candidate(findings, spec, builds)
        else:
            check_control(findings, kind, spec, manifest, release)
    check_runs(findings, document)
    return check_gate(findings, document)


def check(builds, reports):
    """The eligibility document. The same inputs give the same document."""
    manifest = json.loads(reference.MANIFEST.read_bytes())
    checks, artifacts = {}, []
    for number, folder in enumerate(builds, 1):
        findings, facts = read_build(folder, manifest)
        checks[f"build {number}"] = findings.result(folder=str(folder))
        if "payload" in facts:
            artifacts.append(facts)
    checks["reproducibility"] = check_pair(artifacts).result()

    documents = {}
    for path in reports:
        try:
            document = json.loads(path.read_bytes())
            if document["schema"] != SYNC_SCHEMA:
                raise ValueError(f"not a {SYNC_SCHEMA} report")
            documents.setdefault(document["network"], []).append((path, document))
        except UNREADABLE as error:
            findings = Findings()
            findings.unreadable(error)
            checks[f"report {path}"] = findings.result()
    for profile in manifest["profiles"]:
        findings, facts = Findings(), {}
        found = documents.pop(profile["name"], [])
        if not found:
            findings.missing.append("no sync report")
        elif len(found) > 1:
            findings.failures.append(f"{len(found)} reports: name only the release report")
        else:
            [(path, document)] = found
            facts = {"report": str(path), "sha256": image.bundle.digest(path)}
            try:
                facts["lab_gate"] = check_report(findings, document, profile, manifest, artifacts)
            except UNREADABLE as error:
                findings.unreadable(error)
        checks[f"sync {profile['name']}"] = findings.result(**facts)
    for network in documents:
        findings = Findings()
        findings.failures.append("a report for a network without a profile")
        checks[f"sync {network}"] = findings.result()

    verdicts = {entry["verdict"] for entry in checks.values()}
    artifact = None
    if checks["reproducibility"]["verdict"] == "pass":
        first = artifacts[0]
        artifact = {"version": first["version"], "bundle_sha256": first["archive"],
                    "marrow_sha256": first["marrow"],
                    "images": first["manifests"]}
    return {"schema": SCHEMA,
            "verdict": "fail" if "fail" in verdicts else "unproven" if "unproven" in verdicts else "pass",
            "release": NOT_AWARDED, "artifact": artifact,
            "rules": {name: image.bundle.digest(ROOT / name) for name in RULES}, "checks": checks}


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    recording = commands.add_parser("record", help="build offline and keep the outputs with a record")
    recording.add_argument("--out", type=Path, required=True, metavar="DIR")
    checking = commands.add_parser("check", help="judge two builds and the sync reports")
    checking.add_argument("--build", type=Path, action="append", default=[], metavar="DIR")
    checking.add_argument("--report", type=Path, action="append", default=[], metavar="FILE")
    checking.add_argument("--out", type=Path, metavar="FILE")
    args = parser.parse_args(argv)
    if args.command == "record":
        try:
            record(args.out.resolve())
        except (image.Failure, OSError, ValueError, subprocess.CalledProcessError) as error:
            print(f"evidence: {error}", file=sys.stderr)
            return 1
        print(f"evidence: outputs and build.json in {args.out}")
        return 0
    if len(args.build) > 2:
        parser.error("name two builds")
    document = check(args.build, args.report)
    text = json.dumps(document, indent=1) + "\n"
    if args.out:
        args.out.write_text(text)
    sys.stdout.write(text)
    return EXIT[document["verdict"]]


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
