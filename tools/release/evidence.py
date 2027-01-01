#!/usr/bin/env python3
"""Check whether one code artifact is eligible for a release. It never awards a release.

    evidence.py record --out DIR                # on each build host, after `make fetch`
    evidence.py check --build DIR --build DIR [--report FILE]... [--qualification DIR]...
                      [--migration FILE]... [--out FILE]

record runs `make image`, which builds offline (tools/isolate/isolate.py), and keeps the bundle
archive, the image outputs and build.json: the machine, the source commit that the bundle names,
the digests of the pinned inputs and offline steps of this checkout, and the output digests.

check needs two such folders from two machines with the same bytes of a clean commit, and one
tools/sync/bench.py report for each profile. A report must measure the release point of the
profile (its longest prefix in tools/state/points.json) against a source on another machine, run
the bin/marrow and lib/ of the build and the pinned builds of the controls, and pass the lab gate of
tools/sync/report.py, which check computes again from the runs. No run can have environment
overrides; the candidate only names the folder of its network files (MARROW_CACHE). A folder
without build.json, such as a copy of .build/, shows neither its machine nor an offline build.

check also needs, for each profile in run and serve mode, a passing case of
tools/qualification/qualify.py and a report of tools/migration/rehearse.py, both of the same
artifact. --qualification names an --out folder of `qualify.py run`; repeat it for the folders
of other machines. check merges them as `qualify.py report` does: the harness and the profile
pins must be those of this checkout, and the candidate must be the bin/marrow, lib/ and
share/marrow/ of the bundle archive, byte for byte. --migration names one `rehearse.py --report`
file. It must have run the packaged bundle: its bin/marrow and its SHA256SUMS must be those of
the archive. The --dingo-single-peer lab setting counts only on Prime and Cardano, and the
output states it as a limit.
The sync and migration reports must name the same lab files as this checkout.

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
import math
from pathlib import Path
import re
import signal
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zlib

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "tools" / name)
                for name in ("image", "sync", "reference", "state", "clients", "qualification")]
import image  # noqa: E402  reads and checks a bundle archive
import labfiles  # noqa: E402
import nodes  # noqa: E402
import probe  # noqa: E402
state_n2c = sys.modules.pop("n2c")  # the tools/state/n2c.py of probe
import qualify  # noqa: E402  the relay cases; its client modules import tools/clients/n2c.py
sys.modules["n2c"] = state_n2c
import reference  # noqa: E402
import report  # noqa: E402  the lab gate

POINTS = ROOT / "tools/state/points.json"
SCHEMA = "marrow-release-evidence/2"
BUILD_SCHEMA = "marrow-build-record/3"
SYNC_SCHEMA = report.SCHEMA
BUILD = ["make", "image"]
# The offline steps of `make image` and its pinned inputs; the bundle holds the network pins.
INPUTS = ("Makefile", "scripts/build.sh", "tools/isolate/isolate.py",  # the offline steps
          "tools/linux-amd64.sha256", "package.lock", "native/headers/Cargo.lock",  # toolchain
          "native/plutus/go.sum", "scripts/headers.sh", "scripts/plutus.sh",  # and dependencies
          "scripts/clean-env.sh", "scripts/go-asm.sh",  # the compiler settings
          "tools/release/pins.sha256", "tools/image/pins.sha256")  # packages of the outputs
# What decides a verdict; the output gives the digest of each.
RULES = ("tools/release/evidence.py", "tools/state/points.json", "tools/image/pins.sha256",
         "tools/qualification/qualify.py",
         *(f"fixtures/operator/relay-{network}.yaml" for network in qualify.NETWORKS))
NOT_AWARDED = ("not awarded: this checks only the code artifact and its recorded sync, qualification "
               "and migration evidence; ROADMAP M6 also requires M1 to M5, its publications and a "
               "release decision, and deployment is a separate decision")
# What a pass does not show.
LIMITS = ("sync: Dingo requires the core state checks only. The post_restart rows also give "
          "the results of the other state checks. A timing pass does not mean all answers match.",
          "sync: a stopped control gives only a lower time bound. Only full runs have post_restart rows.",
          f"qualification: {qualify.OUTSIDE}",
          "qualification and migration run short fixed histories in a closed lab, not a live network",
          "qualification and migration record no environment: BLOOD_THREADS of their caller reaches Marrow")
# Where rehearse.py --dingo-single-peer counts, and the settings that it appends to the relay YAML.
SINGLE_PEER = ("prime-mainnet", "prime-testnet", *reference.CARDANO_NETWORKS)
SINGLE_PEER_YAML = (b"\nvalidateHistorical: true\nstrictUtxoValidation: true\nintersectTip: false\n"
                    b"mithril:\n  enabled: false\ngenesisBootstrap:\n  enabled: false\n")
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
    [archive] = folder.glob("*.tar.gz")
    source = json.loads(image.read_bundle(archive)["share/marrow/bundle.json"][1]).get("source")
    document = {"schema": BUILD_SCHEMA, "command": " ".join(BUILD), "source": source, "inputs": build_inputs(root),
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
    source = info.get("source") or {}
    if source.get("tree") != "clean":
        findings.missing.append(f"the bundle does not name a clean commit: {source}")
    facts.update(version=info["version"], source=source, archive=image.bundle.digest(archive),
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
            named = (labels.get("marrow.bundle.sha256"), labels.get("org.opencontainers.image.version"),
                     labels.get("org.opencontainers.image.revision"), labels.get("marrow.source.tree"))
            findings.require(named == (facts["archive"], facts["version"], facts["source"].get("commit"),
                                       facts["source"].get("tree")), f"the {mode} image names another bundle")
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
    findings.require(document.get("source") == facts["source"], "build.json names another source than the bundle")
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
    findings.require(point["node"] == release, f"the release point was not pinned with cardano-node {release}")
    findings.require(document["chunks"] == point["chunks"],
                     f"{document['chunks']} chunks, not the {point['chunks']} of the release point")
    findings.require(source["node"] == f"cardano-node {release}", f"the source is not cardano-node {release}")
    findings.require(source["tip"] == {**point["tip"], "era": point["era"]},
                     "the source does not end at the release point")
    blocks = sum(era["blocks"] for era in document["work"].values())
    findings.require(blocks == point["height"],
                     f"{blocks} blocks measured, not the {point['height']} of the release point")
    transactions = sum(era["transactions"] for era in document["work"].values())
    findings.require(transactions == point["transactions"],
                     f"{transactions} transactions measured, not the {point['transactions']} of the release point")
    # Replay records the number of planned script purposes, even when
    # evaluation stops at the first failure. The archive gives it independently.
    for field, pin in (("redeemers", "script_runs"), ("collateral_transactions", "collateral_transactions")):
        if any(field not in era for era in document["work"].values()):
            findings.missing.append(f"no complete count of {field} by era")
            continue
        count = sum(era[field] for era in document["work"].values())
        findings.require(count == point[pin], f"{count} {field} measured, not the {point[pin]} of the release point")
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
        source = facts["source"]
        version = f"marrow {facts['version']}\ngit rev {source.get('commit')}, tree {source.get('tree')}"
        findings.require(spec["version"] == version, f"the candidate is {spec['version']!r}")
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


def unverified(run, spec, blocks, source):
    """Why a successful run does not show what bench.py checks."""
    kind, checks = run["node"], run["checks"]
    problems = []
    if run["argv"][0] != spec["binary"]:
        problems.append("ran another program than the recorded one")
    if run["resources"].get("oom_kills"):
        problems.append("out-of-memory kills")
    if kind == "dingo" and nodes.DINGO_STRICT not in run["dingo_yaml"]:
        problems.append("no historical and strict UTxO validation")
    if not run["ok"]:  # report.lab_gate verifies the lower bound and the earlier full run.
        return problems
    required = probe.CORE if kind == "dingo" else probe.STRICT
    problems += [f"{name} not compared" for name in required if name not in checks["state"]]
    problems += probe.state_problems(checks["state"], kind)
    ready = checks.get("ready_state", {})
    for name in probe.READY:
        if ready.get(name) not in ("exact", "equivalent"):
            problems.append(f"{name} not verified before the forced stop")
    if source.get("utxo") and any(checks.get("utxo", {}).get(key) != source["utxo"][key]
                                  for key in ("outputs", "rows_blake2b256")):
        problems.append("the recovered output set differs from the source")
    if checks["serving"]["chainsync_headers"] != blocks:
        problems.append("did not serve the whole chain")
    samples = source.get("sample_blocks")
    if not isinstance(samples, int) or not 0 < samples <= blocks or checks["serving"]["blockfetch_blocks"] != samples:
        problems.append("did not serve the expected block samples")
    times = run["times"]
    stages = [times.get(name) for name in ("n2c_s", "tip_s", "fetch_s", "query_s")]
    if (any(not isinstance(t, (int, float)) or not math.isfinite(t) or t < 0
            for t in [*stages, times.get("recovered_s")])
            or stages != sorted(stages) or times.get("ready_s") != stages[-1]):
        problems.append("missing or inconsistent sync and recovery times")
    if run.get("stop", {}).get("status") not in (0, -signal.SIGINT):
        problems.append("no orderly stop after recovery")
    return problems


def post_restart(run):
    """Show all state checks, including diagnostics that do not disqualify a control."""
    state = run["checks"]["state"]
    exact = equivalent = 0
    different, unavailable = [], []
    for name in probe.STRICT:
        result = state.get(name)
        if result == "exact":
            exact += 1
        elif result == "equivalent":
            equivalent += 1
        elif result == "different":
            different.append(name)
        else:
            unavailable.append(name)
    return {"sequence": run["sequence"], "node": run["node"], "exact": exact,
            "equivalent": equivalent, "different": different, "unavailable": unavailable}


def check_runs(findings, document):
    runs = document["runs"]
    planned = [(turn, position, kind) for turn, row in enumerate(document["order"])
               for position, kind in enumerate(row)]
    findings.require([run["sequence"] for run in runs] == list(range(len(runs)))
                     and [(run["round"], run["position"], run["node"]) for run in runs] == planned[:len(runs)],
                     "the runs are not in the planned order")
    blocks = sum(era["blocks"] for era in document["work"].values())
    for run in runs:
        if report.measured(run):  # the lab gate judges a failed run
            problems = unverified(run, document["nodes"][run["node"]], blocks, document["source"])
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
    return {key: gate[key] for key in ("verdict", "control", "controls", "ratio", "ratio_upper_bound", "threshold")}


def check_harness(findings, document, expected):
    measured = document.get("harness")
    if measured is None:
        findings.missing.append("no hashes of the lab files")
    else:
        findings.require(measured == expected, "the report came from a different lab revision")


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


# Relay cases and migration rehearsals.

def candidate_digest(facts):
    """The digest that qualify.py gives the bin/marrow, lib/ and share/marrow/ of a build."""
    return qualify.digest({path: digest for path, (_, digest) in facts["payload"].items()
                           if path == "bin/marrow" or path.startswith(("lib/", "share/marrow/"))})


def check_qualification(checks, folders, manifest, builds):
    """One check for each case of qualify.py, from the records of `folders` merged as
    `qualify.py report` merges them, and one for each folder without a record. Returns the
    harness digest that the records must have."""
    names = {(profile["name"], mode): f"qualification {profile['name']} {mode}"
             for profile in manifest["profiles"] for mode in qualify.MODES}
    found, facts = {name: Findings() for name in names.values()}, {}
    digests = {candidate_digest(build) for build in builds}
    try:
        merged = qualify.merge(folders, next(iter(digests)) if len(digests) == 1 else None)
    except UNREADABLE as error:
        for name, findings in found.items():
            findings.unreadable(error)
            checks[name] = findings.result()
        return None
    for case in merged["cases"]:
        name = names[case["network"], case["mode"]]
        findings = found[name]
        if case["status"] == "missing":
            findings.missing.append("no qualification record")
            continue
        if case["status"] == "fail":
            findings.failures += case["reasons"]
        elif case["status"] == "unavailable":
            findings.missing += [f"unavailable: {reason}" for reason in case["reasons"]]
        if not builds:
            findings.missing.append("no build to compare the candidate with")
        findings.require(digests <= {merged["candidate"]["digest"]},
                         "the qualification ran other bytes than the build")
        facts[name] = {"records": {path: image.bundle.digest(Path(path)) for path in case["records"]}}
    for entry in merged["rejected"]:
        record, reason = entry["record"], entry["reason"]
        if reason == "no case record":  # a folder in which nothing was recorded
            found.setdefault(f"qualification {record}", Findings()).missing.append(reason)
            continue
        path = Path(record)
        if path.name == "record.json":
            keys = [(path.parent.parent.name, path.parent.name)]
        else:  # a network whose runs do not agree
            keys = [(record, mode) for mode in qualify.MODES]
        for name in [names[key] for key in keys if key in names] or [f"qualification {record}"]:
            found.setdefault(name, Findings()).failures.append(f"{record}: {reason}")
    for name, findings in found.items():
        checks[name] = findings.result(**facts.get(name, {}))
    return merged["harness"]["digest"]


def check_migration(findings, document, profile, builds):
    """One report of rehearse.py for `profile`: a pass of the packaged bytes against the pinned
    stock program of its mode, as far as the report shows it. Returns whether Dingo ran with
    one peer."""
    name, mode, node = profile["name"], document["mode"], profile["reference"]["node"]
    stock, launch = ((f"cardano-node {node} ", "cardano-node run ") if mode == "run"
                     else ("v0.103.3 ", "dingo serve "))
    findings.require(document["result"] == "passed", f"the rehearsal result is {document['result']!r}")
    findings.require(document["upstream"] == f"cardano-node {node}", f"the upstream is not cardano-node {node}")
    findings.require(document["stock"].startswith(stock), f"the old service was {document['stock']!r}")
    findings.require(document["launch"].startswith(launch), f"not a {mode} launch")

    bundle = document["bundle"]
    sums = bundle.get("sha256sums_sha256")
    if sums is None or not bundle["listed"]:
        findings.missing.append("the report does not bind the packaged bytes (bundle sha256sums_sha256)")
    if not builds:
        findings.missing.append("no build to compare the rehearsed bundle with")
    for facts in builds:
        findings.require(bundle["marrow_sha256"] == facts["marrow"],
                         "the rehearsal ran another bin/marrow than the build")
        findings.require(document["marrow"] == f"marrow {facts['version']}",
                         f"the rehearsal ran {document['marrow']!r}")
        findings.require(sums in (None, facts["payload"]["SHA256SUMS"][1]),
                         "the SHA256SUMS of the rehearsed bundle is not that of the build")

    refused = {entry["case"]: entry["exit"] for entry in document["refusals"]}
    findings.require(len(document["refusals"]) == 2 and refused == {"old volume": 1, "changed genesis": 2},
                     "Marrow did not refuse both the old volume and a changed genesis file as expected")
    volume = document["old_volume"]
    findings.require(volume["entries"] > 0 and volume["bytes"] > 0 and DIGEST.fullmatch(volume["sha256"]),
                     "no digest of the stopped volume")
    blocks = document["blocks"]
    findings.require(0 < blocks["replayed"] <= blocks["old"] < blocks["upstream"]
                     and blocks["fetched by Marrow"] == blocks["upstream"] - blocks["replayed"]
                     and blocks["fetched by the old program on rollback"] == blocks["upstream"] - blocks["old"]
                     and document["served_blocks"] == dict.fromkeys(("marrow", "rollback"), blocks["upstream"]),
                     "Marrow and the restored program did not serve every upstream block")
    clients = document["clients"]
    clis = {f"cardano-cli of cardano-node {node}"}
    if mode == "serve":
        clis.add(f"cardano-cli of cardano-node {reference.CLI_RELEASE}")
    findings.require(set(clients["marrow"]["tip read by"]) == clis and clients["old"]["tip read by"]
                     and clients["rollback"] == clients["old"]
                     and (mode != "run" or clients["marrow"] == clients["old"]),
                     "the old clients did not return or a required CLI could not read Marrow")

    if mode == "run":
        findings.require("dingo_single_peer" not in document, "a run mode report has Dingo settings")
        return False
    if not {"dingo_single_peer", "dingo_yaml_sha256"} <= document.keys():
        findings.missing.append("the report does not record the Dingo settings")
        return False
    single = bool(document["dingo_single_peer"])
    findings.require(not single or name in SINGLE_PEER, f"--dingo-single-peer does not count for {name}")
    settings = (ROOT / f"fixtures/operator/relay-{name}.yaml").read_bytes()
    settings += SINGLE_PEER_YAML if single else b""
    findings.require(document["dingo_yaml_sha256"] == hashlib.sha256(settings).hexdigest(),
                     "the Dingo settings are not those of this checkout")
    return single


def check_migrations(checks, paths, manifest, builds, harness):
    """One check for each profile and mode, from the report of its rehearsal."""
    documents = read_reports(checks, paths, "migration",
                             lambda document: (document["profile"], document["mode"]))
    for profile in manifest["profiles"]:
        for mode in qualify.MODES:
            findings, facts = Findings(), {}
            if found := only_report(findings, documents.pop((profile["name"], mode), []), "migration"):
                path, document = found
                facts = {"report": str(path), "sha256": image.bundle.digest(path)}
                try:
                    check_harness(findings, document, harness)
                    if check_migration(findings, document, profile, builds):
                        facts["dingo_single_peer"] = True
                except UNREADABLE as error:
                    findings.unreadable(error)
            checks[f"migration {profile['name']} {mode}"] = findings.result(**facts)
    for network, mode in documents:
        findings = Findings()
        findings.failures.append("a report for a profile and mode without a rehearsal")
        checks[f"migration {network} {mode}"] = findings.result()


# The document.

def read_reports(checks, paths, kind, key):
    """key(document) -> [(path, document)]; a file that cannot be read gets its own check."""
    documents = {}
    for path in paths:
        try:
            document = json.loads(path.read_bytes())
            documents.setdefault(key(document), []).append((path, document))
        except UNREADABLE as error:
            findings = Findings()
            findings.unreadable(error)
            checks[f"{kind} {path}"] = findings.result()
    return documents


def only_report(findings, found, kind):
    """The one report of a check, or None: a second one would hide which attempt counts."""
    if not found:
        findings.missing.append(f"no {kind} report")
    elif len(found) > 1:
        findings.failures.append(f"{len(found)} reports: name only the release report")
    else:
        return found[0]
    return None


def sync_network(document):
    if document["schema"] != SYNC_SCHEMA:
        raise ValueError(f"not a {SYNC_SCHEMA} report")
    return document["network"]


def check(builds, reports, qualifications=(), migrations=()):
    """The eligibility document. The same inputs give the same document."""
    manifest = json.loads(reference.MANIFEST.read_bytes())
    checks, artifacts = {}, []
    for number, folder in enumerate(builds, 1):
        findings, facts = read_build(folder, manifest)
        checks[f"build {number}"] = findings.result(folder=str(folder))
        if "payload" in facts:
            artifacts.append(facts)
    checks["reproducibility"] = check_pair(artifacts).result()

    sync = labfiles.hashes(labfiles.SYNC)
    migration = labfiles.hashes(labfiles.MIGRATION)
    documents = read_reports(checks, reports, "report", sync_network)
    for profile in manifest["profiles"]:
        findings, facts = Findings(), {}
        if found := only_report(findings, documents.pop(profile["name"], []), "sync"):
            path, document = found
            facts = {"report": str(path), "sha256": image.bundle.digest(path)}
            try:
                check_harness(findings, document, sync)
                facts["lab_gate"] = check_report(findings, document, profile, manifest, artifacts)
                facts["post_restart"] = [post_restart(run) for run in document["runs"] if run["ok"]]
                facts["stopped_controls"] = [
                    {key: run[key] for key in ("sequence", "node", "ready_lower_bound_s")}
                    for run in document["runs"] if "ready_lower_bound_s" in run]
            except UNREADABLE as error:
                findings.unreadable(error)
        checks[f"sync {profile['name']}"] = findings.result(**facts)
    for network in documents:
        findings = Findings()
        findings.failures.append("a report for a network without a profile")
        checks[f"sync {network}"] = findings.result()
    harness = check_qualification(checks, qualifications, manifest, artifacts)
    check_migrations(checks, migrations, manifest, artifacts, migration)

    verdicts = {entry["verdict"] for entry in checks.values()}
    artifact = None
    if checks["reproducibility"]["verdict"] == "pass":
        first = artifacts[0]
        artifact = {"version": first["version"], "source": first["source"], "bundle_sha256": first["archive"],
                    "marrow_sha256": first["marrow"], "sha256sums_sha256": first["payload"]["SHA256SUMS"][1],
                    "candidate_digest": candidate_digest(first), "images": first["manifests"]}
    limits = list(LIMITS)
    if single := [name for name, entry in checks.items() if entry.get("dingo_single_peer")]:
        limits.append(f"{', '.join(single)}: Dingo ran with --dingo-single-peer, one trusted root instead of "
                      "Genesis bootstrap; no evidence for a public bootstrap or the unmodified Dingo settings")
    return {"schema": SCHEMA,
            "verdict": "fail" if "fail" in verdicts else "unproven" if "unproven" in verdicts else "pass",
            "release": NOT_AWARDED, "artifact": artifact, "limits": limits, "qualification_harness": harness,
            "rules": sync | migration | labfiles.hashes(RULES), "checks": checks}


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    recording = commands.add_parser("record", help="build offline and keep the outputs with a record")
    recording.add_argument("--out", type=Path, required=True, metavar="DIR")
    checking = commands.add_parser("check", help="judge two builds and their release evidence")
    checking.add_argument("--build", type=Path, action="append", default=[], metavar="DIR")
    checking.add_argument("--report", type=Path, action="append", default=[], metavar="FILE")
    checking.add_argument("--qualification", type=Path, action="append", default=[], metavar="DIR")
    checking.add_argument("--migration", type=Path, action="append", default=[], metavar="FILE")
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
    document = check(args.build, args.report, args.qualification, args.migration)
    text = json.dumps(document, indent=1) + "\n"
    if args.out:
        args.out.write_text(text)
    sys.stdout.write(text)
    return EXIT[document["verdict"]]


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
