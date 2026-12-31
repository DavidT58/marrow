#!/usr/bin/env python3
"""Regenerate vectors.json from the pinned Plutigo v0.13.5 test fixtures.

usage: extract.py MODULE_DIR
MODULE_DIR is the "Dir" field of
`go mod download -json github.com/blinklabs-io/plutigo@v0.13.5`.

Scripts are stored as ledger script bytes: a CBOR byte string around the FLAT
program. "runs" are evaluations, "checks" are the ledger's admission verdicts.
Each records the basis of its expected result:
  node      the status, and the units when listed, were recorded from cardano-node
  derived   follows from a node result or from the reference sources: a recorded
            exact cost minus one unit must exhaust the budget, a non-terminating
            script can only exhaust it, parameters a short cost model lacks cost
            maxBound, builtins exist from the version in the reference tables, and
            deserialiseScript fixes the wrapper rules
  contract  behavior of the plutus library (absent model, interruption, refusal of
            an argument that is not one CBOR item, no verdict)
"""

import gzip
import hashlib
import json
import re
import sys
from pathlib import Path

MODULE = "github.com/blinklabs-io/plutigo"
VERSION = "v0.13.5"
COMMIT = "60a5fad1e593ff83568aa49b89f292a8d80abbca"
GO_SUM = "h1:9AonO9wxdpwcLUigoGhqN7edYztU8eUeDoHKqLHLZ1E="
MAINNET = "replay/testdata/mainnet.json"
FAILURES = "cek/testdata/node_budget_failures_pv11.json.gz"
TRUTH = "cek/testdata/node_ground_truth_pv11.json.gz"
SHA256 = {
    MAINNET: "b2f1f5e654ad1e1da84cd0aebbde02cc3fb07695ccfe985a44fc65921050f7e5",
    FAILURES: "3d5f0a030848022e86bc5e1528758e1e15dace44b1973586fcaee443c8498776",
    TRUTH: "9dfb5b9e4694c4a460725fc95fd09de5115f523b7876567f893a3fa100e75fae",
}
AVAILABILITY = Path(__file__).resolve().parents[2] / "native/plutus/testdata/availability.json"
# Real-node verdicts at declared budgets: exact cost, one unit short, mid-script.
FAILURE_CASES = [
    "B-mixv1-exact", "B-mixv1-cpu-1", "B-mixv1-mem-1", "B-mixv1-e23-step6x18-cpu",
    "B-mixv2-exact", "B-mixv2-cpu-1", "B-mixv2-mem-1",
    "B-mix20-exact", "B-mix20-cpu-1", "B-mix20-mem-1", "B-mix20-e27-builtin-cpu",
    "B2-div0-after-overspend", "B2-err-startup-only", "B-droplist-exact",
]
# Real-node verdicts: argument count per language and purpose, the V3 unit result
# rule, a script the ledger refuses to decode, and a non-terminating script.
TRUTH_CASES = [
    "R-int42-V1-spend", "R-int42-V2-spend", "R-int42-V2", "R-int42-V3",
    "AV-multiIndexArray-V3", "X-omega-mainnet",
]
# Real-node admission verdicts: program versions, encodings, constants and bounds.
TRUTH_CHECKS = [
    "F-ver-1.2.0-V3", "F-ver-2^64.0.0-V2", "F-ver-1.0.0-case-V3", "F-var-11groups-V3",
    "AV-multiIndexArray-V1", "D-accept-bytes-65", "D-accept-float", "VF-accept-duplicate-tokens",
    "Z-tags33-V1-spend", "P-C2-type-33-tags", "P-C4-constr-1025-fields",
]
# (language, FLAT builtin tag, protocol version): addInteger, serialiseData,
# verifyEcdsaSecp256k1Signature, integerToByteString, andByteString, expModInteger.
GATES = [
    (1, 0, 5), (1, 51, 10), (1, 51, 11), (2, 51, 6), (2, 51, 7), (2, 52, 7), (2, 52, 8),
    (2, 73, 9), (2, 73, 10), (3, 0, 8), (3, 0, 9), (3, 75, 9), (3, 75, 10), (3, 87, 10),
    (3, 87, 11),
]
LANGUAGE = {"PlutusV1": 1, "PlutusV2": 2, "PlutusV3": 3, "V1": 1, "V2": 2, "V3": 3}
INTRODUCED = {1: 5, 2: 7, 3: 9}
UNIT_ARGUMENT = "d87980"  # Constr 0 []: the node fixture scripts ignore their arguments
TX_LIMIT = (10_000_000_000, 16_500_000)
MAX_I64 = 2**63 - 1
TIMEOUT_MS = 120_000
DEADLINE_MS = 200


def load(root, name):
    data = (root / name).read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != SHA256[name]:
        raise SystemExit(f"{name}: sha256 {digest} does not match the pin")
    return json.loads(gzip.decompress(data) if name.endswith(".gz") else data)


def ledger_bytes(flat):
    """The ledger script: the FLAT program as a definite-length CBOR byte string."""
    size = len(flat)
    if size < 24:
        head = bytes([0x40 + size])
    elif size < 0x100:
        head = bytes([0x58, size])
    elif size < 0x10000:
        head = b"\x59" + size.to_bytes(2, "big")
    else:
        head = b"\x5a" + size.to_bytes(4, "big")
    return head + flat


def script_hash(language, script):
    """The ledger script hash: blake2b-224(language || script bytes)."""
    return hashlib.blake2b(bytes([language]) + script, digest_size=28).hexdigest()


def flat_program(version, term):
    """A FLAT program from its version naturals, the term's bits and the filler 0..01."""
    bits = term + "0" * (7 - len(term) % 8) + "1"
    return bytes(version) + int(bits, 2).to_bytes(len(bits) // 8, "big")


# (program 1.0.0 (con unit ())): term 4, type list [3].
UNIT = flat_program((1, 0, 0), "0100" + "10011" + "0")
# (program 1.1.0 (con (array integer) [])): type list [apply, array, integer], no items.
ARRAY = flat_program((1, 1, 0), "0100" + "10111" + "11100" + "10000" + "0" + "0")


def run(script, model, cpu, memory, status, basis, used=(), timeout_ms=TIMEOUT_MS):
    """One evaluation. `status` is an evaluation status, or `MalformedArgument`."""
    return {
        "script": script,
        "cost_model": model,
        "cpu": cpu,
        "memory": memory,
        "timeout_ms": timeout_ms,
        "status": status if status == "MalformedArgument" else f"Status.{status}",
        "used": list(used),
        "basis": basis,
    }


class Vectors:
    def __init__(self):
        self.cost_models = {}
        self.scripts = {}
        self.runs = []
        self.checks = []

    def model(self, language, origin, parameters):
        """Name of an equal cost model, or a new name after its origin."""
        for name, known in self.cost_models.items():
            if known == parameters:
                return name
        name = f"PlutusV{language}-{origin}"
        if name in self.cost_models:
            raise SystemExit(f"two different cost models named {name}")
        self.cost_models[name] = parameters
        return name

    def prefix_model(self, name, length):
        """Name of the first `length` parameters of the cost model `name`."""
        short = f"{name}-first{length}"
        self.cost_models[short] = self.cost_models[name][:length]
        return short

    def script(self, name, language, script, source, protocol_major=11, arguments=()):
        entry = {
            "language": language,
            "protocol_major": protocol_major,
            "script": script.hex(),
            "arguments": list(arguments),
            "source": source,
        }
        if self.scripts.setdefault(name, entry) != entry:
            raise SystemExit(f"two different scripts named {name}")
        return name

    def check(self, script, protocol_major, status, basis):
        self.checks.append({
            "script": script,
            "protocol_major": protocol_major,
            "status": f"ScriptCheck.{status}",
            "basis": basis,
        })


def mainnet_runs(vectors, corpus):
    for case in corpus["cases"]:
        language = LANGUAGE[case["language"]]
        script = ledger_bytes(bytes.fromhex(case["flat_program_hex"]))
        expected_hash = case["metadata"]["script_hash"]
        if script_hash(language, script) != expected_hash:
            raise SystemExit(f"{case['id']}: script does not match its script hash")
        if not case["expected"]["success"]:
            raise SystemExit(f"{case['id']}: expected a successful reference result")
        tx = case["transaction"]
        name = vectors.script(
            f"mainnet-v{language}-{tx['id'][:8]}-{tx['redeemer'].replace(':', '')}",
            language, script, f"{MAINNET}#{case['id']} script {expected_hash}",
            case["protocol_version"]["major"], case["arguments_cbor_hex"])
        model = vectors.model(language, "mainnet", case["cost_model"]["parameters"])
        cpu = case["expected"]["ex_units"]["steps"]
        memory = case["expected"]["ex_units"]["memory"]
        vectors.runs += [
            run(name, model, cpu, memory, "Valid", "node", (cpu, memory)),
            run(name, model, cpu - 1, memory, "BudgetExhausted", "derived"),
            run(name, model, cpu, memory - 1, "BudgetExhausted", "derived"),
        ]


def node_script(vectors, name, case, fixture, source):
    """Add a node fixture script with one unit argument per ledger argument."""
    language = LANGUAGE[case["lang"]]
    count = 1 if language == 3 else 3 if case["purpose"] == "spend" else 2
    vectors.script(name, language, ledger_bytes(bytes.fromhex(case["flat"])), source,
                   fixture["protocolMajor"], [UNIT_ARGUMENT] * count)
    return vectors.model(language, "node", fixture["costModels"][f"PlutusV{language}"])


def failure_runs(vectors, fixture):
    cases = {case["id"]: case for case in fixture["cases"]}
    for case_id in FAILURE_CASES:
        case = cases[case_id]
        family = re.sub(r"-(exact|cpu-1|mem-1|e\d+-.*)$", "", case_id)
        name = f"node-{family}"
        model = node_script(vectors, name, case, fixture, f"{FAILURES}#{family}")
        cpu, memory = case["budget"]["steps"], case["budget"]["mem"]
        if case["outcome"] == "budget":
            used = (cpu - case["remaining"]["steps"], memory - case["remaining"]["mem"])
            vectors.runs.append(run(name, model, cpu, memory, "BudgetExhausted", "node", used))
        elif case["outcome"] == "ok":
            # The exact budget: one unit less leaves a remaining budget of -1.
            for suffix, unit in (("-cpu-1", "steps"), ("-mem-1", "mem")):
                short = cases[case_id.replace("-exact", suffix)]
                if short["budget"][unit] - short["remaining"][unit] != case["budget"][unit]:
                    raise SystemExit(f"{case_id}: budget is not the exact cost")
            vectors.runs.append(run(name, model, cpu, memory, "Valid", "node", (cpu, memory)))
        else:
            vectors.runs.append(run(name, model, cpu, memory, "ScriptFailure", "node"))


def truth_runs(vectors, fixture):
    cases = {case["id"]: case for case in fixture["scripts"]}
    for case_id in TRUTH_CASES:
        case = cases[case_id]
        name = f"node-{case_id}"
        model = node_script(vectors, name, case, fixture, f"{TRUTH}#{case_id}")
        if case["outcome"] == "ok":
            cpu, memory = case["exunits"]["steps"], case["exunits"]["mem"]
            vectors.runs.append(run(name, model, cpu, memory, "Valid", "node", (cpu, memory)))
        elif case["outcome"] == "phase1-reject":
            # A program that does not decode is a script failure when it is evaluated.
            vectors.runs.append(run(name, model, *TX_LIMIT, "ScriptFailure", "node"))
        elif case.get("budget"):
            # It never terminates, so the node's phase-2 failure is exhaustion.
            cpu, memory = case["budget"]["steps"], case["budget"]["mem"]
            vectors.runs.append(run(name, model, cpu, memory, "BudgetExhausted", "derived"))
        else:
            vectors.runs.append(run(name, model, *TX_LIMIT, "ScriptFailure", "node"))


def short_model_runs(vectors):
    """A cost model shorter than the newest one. The ledger charges maxBound for each
    missing parameter (plutus `tagWithParamNames`), never a default value."""
    valid = vectors.runs[0]
    # V1 had 166 parameters at first, and this mainnet script needs no later one.
    vectors.runs.append(run(valid["script"], vectors.prefix_model(valid["cost_model"], 166),
                            valid["cpu"], valid["memory"], "Valid", "derived", valid["used"]))
    # V3 had 297 parameters before dropList came: no limit covers its cost.
    droplist = next(r for r in vectors.runs if r["script"] == "node-B-droplist")
    vectors.runs.append(run(droplist["script"],
                            vectors.prefix_model(droplist["cost_model"], 297),
                            *TX_LIMIT, "BudgetExhausted", "derived"))


def joined_argument_run(vectors):
    """Two items in one argument. Framed as one list, these strings read as three
    unit arguments, and the script then succeeds."""
    source = "node-R-int42-V2-spend"
    reference = next(r for r in vectors.runs if r["script"] == source)
    entry = vectors.scripts[source]
    name = vectors.script(
        f"{source}-joined-argument", entry["language"], bytes.fromhex(entry["script"]),
        entry["source"], entry["protocol_major"], [UNIT_ARGUMENT * 2, "", UNIT_ARGUMENT])
    vectors.runs.append(run(name, reference["cost_model"], reference["cpu"], reference["memory"],
                            "MalformedArgument", "contract"))


def contract_runs(vectors):
    first = vectors.runs[0]
    v3 = next(r for r in vectors.runs if r["script"].startswith("mainnet-v3-"))
    failing = next(r for r in vectors.runs if r["script"] == "node-B2-err-startup-only")
    omega = next(r for r in vectors.runs if r["script"] == "node-X-omega-mainnet")
    # An absent cost model must not select a default.
    for r in (first, v3):
        vectors.runs.append(run(r["script"], "", r["cpu"], r["memory"],
                                "MissingCostModel", "contract"))
    # An interrupted evaluation is neither a pass nor a script failure.
    for r in (first, failing):
        vectors.runs.append(run(r["script"], r["cost_model"], r["cpu"], r["memory"],
                                "Interrupted", "contract", timeout_ms=0))
    # A deadline during evaluation: only the clock can stop this script.
    vectors.runs.append(run(omega["script"], omega["cost_model"], MAX_I64, MAX_I64,
                            "Interrupted", "contract", timeout_ms=DEADLINE_MS))
    # The engine still returns the reference result after the refusals.
    vectors.runs.append(first)


def mainnet_checks(vectors):
    """On-chain scripts: admitted at their protocol version, not before their language."""
    for name, entry in list(vectors.scripts.items()):
        if name.startswith("mainnet-"):
            vectors.check(name, entry["protocol_major"], "WellFormed", "node")
            vectors.check(name, INTRODUCED[entry["language"]] - 1, "Malformed", "derived")
    # Only PlutusV1 and V2 ignore bytes after the script's byte string.
    for prefix, status in (("mainnet-v1-", "WellFormed"), ("mainnet-v3-", "Malformed")):
        name = next(n for n in vectors.scripts if n.startswith(prefix))
        entry = vectors.scripts[name]
        trailing = vectors.script(f"{name}-trailing-byte", entry["language"],
                                  bytes.fromhex(entry["script"]) + b"\x00", "derived from " + name)
        vectors.check(trailing, 11, status, "derived")


def node_checks(vectors, fixture):
    cases = {case["id"]: case for case in fixture["scripts"]}
    for case_id in TRUTH_CHECKS:
        case = cases[case_id]
        name = vectors.script(f"node-{case_id}", LANGUAGE[case["lang"]],
                              ledger_bytes(bytes.fromhex(case["flat"])), f"{TRUTH}#{case_id}")
        status = "Malformed" if case["outcome"] == "phase1-reject" else "WellFormed"
        vectors.check(name, fixture["protocolMajor"], status, "node")


def gate_checks(vectors, availability):
    """A lone builtin at the protocol versions around its introduction."""
    for language, tag, protocol in GATES:
        script = ledger_bytes(flat_program((1, 0, 0), "0111" + format(tag, "07b")))
        name = vectors.script(f"builtin-{tag}-v{language}", language, script,
                              f"(program 1.0.0 (builtin)) with FLAT builtin tag {tag}")
        since = availability["languages"][str(language)][tag]
        status = "WellFormed" if since and protocol >= since else "Malformed"
        vectors.check(name, protocol, status, "derived")


def wrapper_checks(vectors):
    """The CBOR byte string around the program, plutus `deserialiseScript`."""
    definite = ledger_bytes(UNIT)
    cases = [
        ("nonminimal-length", 3, bytes([0x58, len(UNIT)]) + UNIT, "WellFormed"),
        ("indefinite", 2, b"\x5f" + definite + b"\xff", "Malformed"),
        ("trailing-byte", 2, definite + b"\x00", "WellFormed"),
        ("trailing-byte", 3, definite + b"\x00", "Malformed"),
        ("absent", 2, UNIT, "Malformed"),
        ("truncated", 3, definite[:-1], "Malformed"),
    ]
    for kind, language, script, status in cases:
        name = vectors.script(f"wrapper-{kind}-v{language}", language, script,
                              "(program 1.0.0 (con unit ()))")
        vectors.check(name, 11, status, "derived")


def verdict_checks(vectors):
    """An unknown protocol version, the bounds that plutus 1.71 has from protocol 11 only, and
    the array constant as 1.71 encodes it, which older releases cannot decode. plutuscheck
    judges a check below protocol 11 with plutus 1.45."""
    unit = vectors.script("unit-v3", 3, ledger_bytes(UNIT), "(program 1.0.0 (con unit ()))")
    vectors.check(unit, 12, "Undecided", "contract")
    for name in ("node-P-C2-type-33-tags", "node-P-C4-constr-1025-fields"):
        vectors.check(name, 10, "WellFormed", "derived")
    array = vectors.script("array-v3", 3, ledger_bytes(ARRAY),
                           "(program 1.1.0 (con (array integer) []))")
    vectors.check(array, 10, "Malformed", "derived")
    vectors.check(array, 11, "WellFormed", "derived")


def write(path, vectors, provenance):
    def compact(value):
        return json.dumps(value, separators=(",", ":"))

    def block(entries):
        return "{\n" + ",\n".join(f"{compact(k)}:{compact(v)}" for k, v in entries) + "\n}"

    def lines(entries):
        return "[\n" + ",\n".join(map(compact, entries)) + "\n]"

    path.write_text(
        "{\n"
        f'"provenance":{json.dumps(provenance, indent=1)},\n'
        f'"cost_models":{block(vectors.cost_models.items())},\n'
        f'"scripts":{block(vectors.scripts.items())},\n'
        f'"runs":{lines(vectors.runs)},\n'
        f'"checks":{lines(vectors.checks)}\n'
        "}\n")


def main():
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    root = Path(sys.argv[1])
    corpus = load(root, MAINNET)
    failures = load(root, FAILURES)
    truth = load(root, TRUTH)
    availability = json.loads(AVAILABILITY.read_text())
    vectors = Vectors()
    mainnet_runs(vectors, corpus)
    failure_runs(vectors, failures)
    truth_runs(vectors, truth)
    short_model_runs(vectors)
    joined_argument_run(vectors)
    contract_runs(vectors)
    mainnet_checks(vectors)
    node_checks(vectors, truth)
    gate_checks(vectors, availability)
    wrapper_checks(vectors)
    verdict_checks(vectors)
    write(Path(__file__).with_name("vectors.json"), vectors, {
        "module": MODULE,
        "version": VERSION,
        "commit": COMMIT,
        "go_sum": GO_SUM,
        "license": "Apache-2.0, Copyright 2026 Blink Labs Software",
        "files_sha256": SHA256,
        "mainnet": "Mainnet transactions from Koios; ExUnits from cardano-node through Koios "
                   "Ogmios evaluateTransaction, 2026-07-28, with the embedded PV11 cost models.",
        "node_budget_failures": failures["provenance"],
        "node_ground_truth": truth["provenance"],
        "short_cost_models": "plutus 261766ad1d582bce8c86bad1af7a3b0e5355b21c, "
                             "PlutusLedgerApi.Common.ParamName.tagWithParamNames: "
                             "missing parameters are maxBound.",
        "builtin_availability": availability["source"],
    })
    print(f"{len(vectors.scripts)} scripts, {len(vectors.runs)} runs, "
          f"{len(vectors.checks)} checks, cost models {sorted(vectors.cost_models)}")


if __name__ == "__main__":
    main()
