#!/usr/bin/env python3
"""Regenerate vectors.json from the pinned Plutigo v0.13.5 test fixtures.

usage: extract.py MODULE_DIR
MODULE_DIR is the "Dir" field of
`go mod download -json github.com/blinklabs-io/plutigo@v0.13.5`.

Each run records the basis of its expected result:
  node      the status, and the units when listed, were recorded from cardano-node
  derived   follows from a node result and a ledger rule: a recorded exact cost minus
            one unit must exhaust the budget, a non-terminating script can only
            exhaust it, and parameters a short cost model lacks cost maxBound
  contract  behavior of the plutus library (absent model, interruption, refusal of
            an argument that is not one CBOR item)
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
LANGUAGE = {"PlutusV1": 1, "PlutusV2": 2, "PlutusV3": 3, "V1": 1, "V2": 2, "V3": 3}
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


def script_hash(language, flat):
    """The ledger script hash: blake2b-224(language || CBOR byte string of FLAT)."""
    size = len(flat)
    if size < 24:
        head = bytes([0x40 + size])
    elif size < 0x100:
        head = bytes([0x58, size])
    elif size < 0x10000:
        head = b"\x59" + size.to_bytes(2, "big")
    else:
        head = b"\x5a" + size.to_bytes(4, "big")
    return hashlib.blake2b(bytes([language]) + head + flat, digest_size=28).hexdigest()


def run(script, model, cpu, memory, status, basis, used=(), timeout_ms=TIMEOUT_MS):
    """One run. `status` is an evaluation status, or `MalformedArgument`."""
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

    def script(self, name, entry):
        if self.scripts.setdefault(name, entry) != entry:
            raise SystemExit(f"two different scripts named {name}")
        return name

    def prefix_model(self, name, length):
        """Name of the first `length` parameters of the cost model `name`."""
        short = f"{name}-first{length}"
        self.cost_models[short] = self.cost_models[name][:length]
        return short


def mainnet_runs(vectors, corpus):
    for case in corpus["cases"]:
        language = LANGUAGE[case["language"]]
        expected_hash = case["metadata"]["script_hash"]
        if script_hash(language, bytes.fromhex(case["flat_program_hex"])) != expected_hash:
            raise SystemExit(f"{case['id']}: program does not match its script hash")
        if not case["expected"]["success"]:
            raise SystemExit(f"{case['id']}: expected a successful reference result")
        tx = case["transaction"]
        name = vectors.script(
            f"mainnet-v{language}-{tx['id'][:8]}-{tx['redeemer'].replace(':', '')}",
            {
                "language": language,
                "protocol_major": case["protocol_version"]["major"],
                "program": case["flat_program_hex"],
                "arguments": case["arguments_cbor_hex"],
                "source": f"{MAINNET}#{case['id']} script {expected_hash}",
            },
        )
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
    vectors.script(name, {
        "language": language,
        "protocol_major": fixture["protocolMajor"],
        "program": case["flat"],
        "arguments": [UNIT_ARGUMENT] * count,
        "source": source,
    })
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
            vectors.runs.append(run(name, model, *TX_LIMIT, "MalformedInput", "node"))
        elif case.get("budget"):
            # It never terminates, so the node's phase-2 failure is exhaustion.
            cpu, memory = case["budget"]["steps"], case["budget"]["mem"]
            vectors.runs.append(run(name, model, cpu, memory, "BudgetExhausted", "derived"))
        else:
            vectors.runs.append(run(name, model, *TX_LIMIT, "ScriptFailure", "node"))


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
    name = vectors.script(f"{source}-joined-argument", dict(
        vectors.scripts[source], arguments=[UNIT_ARGUMENT * 2, "", UNIT_ARGUMENT]))
    vectors.runs.append(run(name, reference["cost_model"], reference["cpu"], reference["memory"],
                            "MalformedArgument", "contract"))


def write(path, vectors, provenance):
    def compact(value):
        return json.dumps(value, separators=(",", ":"))

    def block(entries):
        return "{\n" + ",\n".join(f"{compact(k)}:{compact(v)}" for k, v in entries) + "\n}"

    path.write_text(
        "{\n"
        f'"provenance":{json.dumps(provenance, indent=1)},\n'
        f'"cost_models":{block(vectors.cost_models.items())},\n'
        f'"scripts":{block(vectors.scripts.items())},\n'
        '"runs":[\n' + ",\n".join(compact(r) for r in vectors.runs) + "\n]\n"
        "}\n")


def main():
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    root = Path(sys.argv[1])
    corpus = load(root, MAINNET)
    failures = load(root, FAILURES)
    truth = load(root, TRUTH)
    vectors = Vectors()
    mainnet_runs(vectors, corpus)
    failure_runs(vectors, failures)
    truth_runs(vectors, truth)
    short_model_runs(vectors)
    joined_argument_run(vectors)
    contract_runs(vectors)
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
    })
    print(f"{len(vectors.scripts)} scripts, {len(vectors.runs)} runs, "
          f"cost models {sorted(vectors.cost_models)}")


if __name__ == "__main__":
    main()
