#!/usr/bin/env python3
"""Build fixtures/conformance/ledger-rules.json from the public ledger transaction-rule corpus.

    python3 tools/conformance/ledger_rules.py [--all] [OUTPUT]

Source (both Apache-2.0): scenarios/ledger-rules/fixtures of pragma-org/node-diversity-conformance
at 03e2ce3a189f702796518987c33a61c91f1c03f5, the M3 reference of ROADMAP.md. That copy of Amaru's
corpus lacks three shared parameter files; they come from pragma-org/amaru at
163af01f71435b704e39cb895429c81e8f4c5a49, the dataset commit of its cardano-node report, which
gives all 408 expected results. pkg/ledger/conformance_tests.blood runs the cases.

The bundle keeps transaction and UTxO bytes unchanged. It resolves each parameter "$ref" and
"$override" as the corpus schema defines, and writes the initial state with shorter field names.
It leaves out witness and decoding cases and the files above 100 kB (204,801-byte reference
scripts); --all keeps them, for a local run. It also leaves out the few states that the harness
cannot set, and lists each omission with its reason.
"""
import hashlib
import io
import json
import sys
import tarfile
import urllib.request
from pathlib import Path

SCENARIOS = ("pragma-org/node-diversity-conformance", "03e2ce3a189f702796518987c33a61c91f1c03f5")
AMARU = ("pragma-org/amaru", "163af01f71435b704e39cb895429c81e8f4c5a49")
MISSING = ["preprod-conway-v9-zero-cost-models", "preprod-conway-v10-zero-cost-models",
           "preprod-conway-v10-no-v3-cost-models"]
# SHA-256 of the sorted "name sha256" lines of every file read.
DIGEST = "ba7c74dc19b03e1c696da428f27e4861fca5a9711d5c7ecd6866b884a902183f"
LARGE = 100_000
# The harness cannot set an enacted proposal root: only the governance boundary writes one.
ROOTS = "needs an enacted proposal root"
NO_V3 = "no PlutusV3 cost model: the Conway genesis always gives one"
TWO_EXPIRIES = "proposals of one transaction with two expiries: the harness seeds them together"

HERE = Path(__file__).resolve()
OUTPUT = HERE.parents[2] / "fixtures/conformance/ledger-rules.json"


def fetch(url):
    with urllib.request.urlopen(url, timeout=120) as response:
        return response.read()


def download():
    """Every file that the bundle reads, by its name below the corpus root."""
    repo, commit = SCENARIOS
    prefix = f"node-diversity-conformance-{commit}/scenarios/ledger-rules/fixtures/"
    files = {}
    with tarfile.open(fileobj=io.BytesIO(fetch(f"https://codeload.github.com/{repo}/tar.gz/{commit}"))) as tar:
        for member in tar:
            if member.isfile() and member.name.startswith(prefix):
                name = member.name.removeprefix(prefix)
                if name.endswith(".json") and name.split("/")[0] in ("scenarios", "protocol-parameters",
                                                                     "era-history"):
                    files[name] = tar.extractfile(member).read()
    repo, commit = AMARU
    for stem in MISSING:
        files[f"protocol-parameters/{stem}.json"] = fetch(
            f"https://raw.githubusercontent.com/{repo}/{commit}/crates/amaru-ledger/tests/data/"
            f"transaction/common/protocol-parameters/{stem}.json")
    return files


def digest(files):
    lines = "".join(f"{name} {hashlib.sha256(files[name]).hexdigest()}\n" for name in sorted(files))
    return hashlib.sha256(lines.encode()).hexdigest()


def excluded(case, size, everything):
    if everything:
        return None
    expected = case["expected"]
    predicate = "" if expected == "Pass" else expected.get("predicate", "decoding")
    if case["category"] == "witnesses" or "Witness" in predicate:
        return "witness case"
    if predicate == "decoding":
        return "decoding case"
    if size > LARGE:
        return "file above 100 kB"
    return None


def convert(name, case, parameters, sets):
    state = case["initial_state"]
    source = case["protocol_parameters"]
    values = dict(parameters[source["$ref"].removeprefix("common/")])
    values.update(source.get("$override", {}))
    if values not in sets:
        sets.append(values)
    return {
        "id": name[:5], "name": name[6:], "params": sets.index(values), "slot": case["point"]["slot"],
        "utxo": [[entry["input"], entry["output"]] for entry in state.get("utxo", [])],
        "pools": state.get("pools", []),
        "accounts": [{"credential": a["credential"], "deposit": a["deposit"], "rewards": a.get("rewards", 0),
                      "pool": a.get("pool", {}).get("id"), "drep": a.get("drep", {}).get("id")}
                     for a in state.get("accounts", [])],
        "dreps": [{"credential": d["credential"], "deposit": d["deposit"], "valid_until": d["valid_until"]}
                  for d in state.get("dreps", [])],
        "committee": [{"cold": m["cold_credential"], "status": m.get("status"), "valid_until": m.get("valid_until")}
                      for m in state.get("committee", [])],
        "proposals": [{"tx": p["transaction_id"], "index": p["proposal_index"], "kind": kind, "valid_until": until}
                      for p, kind, until in state.get("proposals", [])],
        "treasury": state.get("pots", {}).get("treasury", 0),
        "reserves": state.get("pots", {}).get("reserves", 0),
        "dormant": state.get("governance_activity", {}).get("consecutive_dormant_epochs", 0),
        "guardrail": state.get("guardrail_script"),
        "tx": case["transaction"],
        "expected": "Pass" if case["expected"] == "Pass" else case["expected"].get("predicate", "DecodingFailure"),
    }


def main():
    args = sys.argv[1:]
    everything = "--all" in args
    args = [a for a in args if a != "--all"]
    output = Path(args[0]) if args else OUTPUT
    files = download()
    found = digest(files)
    if found != DIGEST:
        sys.exit(f"the sources differ from the pinned ones: {found}")
    history = json.loads(files["era-history/preprod-conway.json"])
    assert history == {"stability_window": 129600, "eras": [{"start": {"time": 0, "slot": 0, "epoch": 0},
                       "end": None, "params": {"epoch_size_slots": 432000, "slot_length": 1000,
                                               "era_name": "Conway"}}]}, history
    parameters = {name: json.loads(data) for name, data in files.items() if name.startswith("protocol-parameters/")}
    cases, sets, skipped = [], [], {}
    for name in sorted(files):
        if not name.startswith("scenarios/"):
            continue
        case = json.loads(files[name])
        stem = name.removeprefix("scenarios/").removesuffix(".json")
        assert case["network"] == "preprod" and case["era_history"] == {
            "$ref": "common/era-history/preprod-conway.json"}, stem
        reason = excluded(case, len(files[name]), everything)
        if reason is None and "proposals_roots" in case["initial_state"]:
            reason = ROOTS
        if reason is None and "no-v3" in case["protocol_parameters"]["$ref"]:
            reason = NO_V3
        expiries = {}
        for pid, _, until in case["initial_state"].get("proposals", []):
            expiries.setdefault(pid["transaction_id"], set()).add(until)
        if reason is None and any(len(found) > 1 for found in expiries.values()):
            reason = TWO_EXPIRIES
        if reason:
            skipped.setdefault(reason, []).append(stem[:5])
            continue
        cases.append(convert(stem, case, parameters, sets))
    dump = lambda value: json.dumps(value, separators=(",", ":"), sort_keys=True)
    lines = [
        "{",
        f'"source":{dump({"scenarios": "@".join(SCENARIOS), "parameters": "@".join(AMARU), "digest": found,
                         "license": "Apache-2.0", "copyright": "PRAGMA Association", "excluded": skipped})},',
        '"parameters":[',
        ",\n".join(dump(values) for values in sets),
        "],",
        '"cases":[',
        ",\n".join(dump(case) for case in cases),
        "]",
        "}",
    ]
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text("\n".join(lines) + "\n")
    print(f"{output}: {len(cases)} cases, {len(sets)} parameter sets; "
          + ", ".join(f"{len(ids)} {reason}" for reason, ids in skipped.items()))


if __name__ == "__main__":
    main()
